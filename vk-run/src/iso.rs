//! Install Linux with the ISO's own installer.
//!
//! `FROM iso:<iso>@sha256:<hex> --kernel=<path> --initrd=<path>[,…] [--append="<args>"]
//! [--initrd-dir=<dir>] [--seed=<dir> [--seed-label=<label>]]`
//!
//! vk boots the installer's kernel and initrds directly from the unmodified ISO, with an
//! empty disk as `vda` and the read-only ISO as `vdb`. The stage supplies all installer-specific
//! settings. `--append` passes kernel arguments, `--initrd-dir` adds files to the initrd
//! (Debian's preseed and hooks) and `--seed` attaches a labelled disk as `vdc` (a Kickstart
//! file or an autoinstall configuration).
//!
//! The installer must call `finish` ([`crate::diskagent::TOOLS`]) to set up vk-agent in the
//! installed system, then power off or restart. vk boots without the installer using
//! `# vk: firmware=bios|uefi` and waits for systemd, warning on failed units or stalled
//! startup. Shutting down completes the base layer. [`crate::winiso`] caches the install
//! and base locally and shares the base through the registry.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use vk_disk::isoread::IsoImage;
use vk_fs::{Dir, Kind};

use crate::build::hex;
use crate::bundle::build::flag;
use crate::bundle::cache::{BUILT_DISK, Scratch};
use crate::bundle::install::{Installer, disk_written, humantime};
use crate::bundle::media::{MediaSource, Pinned};
use crate::diskagent::Agent;
use crate::vmm::Disk;

/// The image scheme of a stage that installs Linux from its ISO.
pub const SCHEME: &str = "iso:";

/// Kernel arguments of every installer, before the stage's: the serial console vk logs, the
/// VMM's only PCI configuration mechanism, and a restart after a panic.
const VK_ARGS: &str = "console=ttyS0,115200 pci=conf1 panic=10";

/// What an install boots from, in its work directory.
const KERNEL: &str = "vmlinux";
const INITRD: &str = "initrd";
const SEED_DISK: &str = "seed.iso";
/// What [`SEED_DISK`] is made of.
const SEED_TREE: &str = "seed";

/// The label of a `--seed` disk without `--seed-label`.
const SEED_LABEL: &str = "VKSEED";

/// How long an install may take.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// An installer waiting for input can go silent. An active one rarely goes a minute
/// without console output or disk growth.
const INSTALL_STALL: Duration = Duration::from_secs(10 * 60);

/// How long the installed system has to boot and answer, then to start.
const BOOT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Stop waiting for progress when a unit may need input or a network the build cannot supply.
const START_STALL: Duration = Duration::from_secs(2 * 60);

/// List the units with pending jobs, then systemd's state.
const START_STATE: &str = "systemctl list-jobs --no-legend --plain 2>/dev/null | \
     while read -r _ unit _; do echo \"$unit\"; done; systemctl is-system-running 2>/dev/null";

/// What a `FROM iso:` stage installs.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub iso: Pinned,
    /// `--kernel`: the installer's kernel, a path in the ISO.
    pub kernel: String,
    /// `--initrd`: its initrds, unpacked one over the other.
    pub initrds: Vec<String>,
    /// `--append`: its kernel arguments, after vk's.
    pub append: String,
    /// `--initrd-dir`: what the stage adds to the initrd, in the order of its paths.
    pub initrd_dir: Vec<Extra>,
    /// `--seed`: a disk for the installer.
    pub seed: Option<Seed>,
    /// Use the paravirtual BIOS unless the stage sets `# vk: firmware=uefi`.
    /// The installer boots without firmware, so most installers prepare only a BIOS disk.
    pub bios: bool,
}

/// A read-only ISO 9660 disk whose label tells the installer where to find its answers.
#[derive(Debug, Clone, PartialEq)]
pub struct Seed {
    label: String,
    files: Vec<Extra>,
}

const FLAGS: [&str; 6] = [
    "kernel",
    "initrd",
    "append",
    "initrd-dir",
    "seed",
    "seed-label",
];

impl Source {
    /// Parse `FROM <image>`, its `flags` and `# vk: firmware=`. Resolve ISO paths against
    /// `context`. Return `None` for other image schemes.
    pub fn of_stage(
        image: &str,
        flags: &[(String, String)],
        firmware: Option<&str>,
        context: &Path,
    ) -> Result<Option<Source>> {
        let Some(iso) = image.strip_prefix(SCHEME) else {
            return Ok(None);
        };
        let source = Source::parse(iso, flags, firmware, context);
        Ok(Some(source.with_context(|| {
            format!("FROM {}", crate::bundle::media::shown_spec(image))
        })?))
    }

    fn parse(
        iso: &str,
        flags: &[(String, String)],
        firmware: Option<&str>,
        context: &Path,
    ) -> Result<Source> {
        for (n, (name, value)) in flags.iter().enumerate() {
            if !FLAGS.contains(&name.as_str()) {
                bail!("unknown flag --{name} (expected --{})", FLAGS.join(", --"));
            }
            if flags[..n].iter().any(|(k, _)| k == name) {
                bail!("--{name} given twice");
            }
            // An empty directory name would select the whole context.
            if value.trim().is_empty() {
                bail!("--{name} needs a value");
            }
            if value.contains(['\n', '\r', '\0']) {
                bail!("--{name} cannot hold newlines");
            }
        }
        let in_iso = |name: &str, path: &str| match path.starts_with('/') {
            true => Ok(path.to_string()),
            false => bail!("--{name}={path}: expected an absolute path in the ISO"),
        };
        let required = |name: &str| {
            flag(flags, name).with_context(|| {
                format!("--{name}=<path> must name the installer's {name} in the ISO")
            })
        };
        let dir = |name: &str, links: bool| match flag(flags, name) {
            Some(dir) => extras(context, dir, links)
                .with_context(|| format!("--{name}={dir}"))
                .map(Some),
            None => Ok(None),
        };
        let label = flag(flags, "seed-label");
        let seed = dir("seed", false)?;
        if label.is_some() && seed.is_none() {
            bail!("--seed-label needs --seed=<dir>");
        }
        let label = label.unwrap_or(SEED_LABEL);
        let plain = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
        if label.len() > 32 || !label.chars().all(plain) {
            bail!("--seed-label={label}: expected at most 32 of A-Z, 0-9 and _");
        }
        Ok(Source {
            iso: Pinned::parse(iso, context)?,
            kernel: in_iso("kernel", required("kernel")?)?,
            initrds: required("initrd")?
                .split(',')
                .map(|path| in_iso("initrd", path))
                .collect::<Result<_>>()?,
            append: flag(flags, "append").unwrap_or_default().trim().to_string(),
            initrd_dir: dir("initrd-dir", true)?.unwrap_or_default(),
            seed: seed.map(|files| Seed {
                label: label.to_string(),
                files,
            }),
            bios: match firmware {
                None | Some("bios") => true,
                Some("uefi") => false,
                Some(other) => bail!("`# vk: firmware={other}`: expected bios or uefi"),
            },
        })
    }

    /// The installer's kernel command line.
    fn command_line(&self) -> String {
        format!("{VK_ARGS} {}", self.append).trim_end().to_string()
    }

    fn firmware(&self) -> &'static str {
        if self.bios { "bios" } else { "uefi" }
    }
}

impl Seed {
    /// Write the seed disk with vk's tools in `work`.
    fn disk(&self, work: &Path) -> Result<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        let tree = work.join(SEED_TREE);
        std::fs::create_dir(&tree).with_context(|| format!("creating {}", tree.display()))?;
        let write = |path: &str, mode: u32, bytes: &[u8]| -> Result<()> {
            let path = tree.join(path);
            std::fs::write(&path, bytes)
                .and_then(|()| std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)))
                .with_context(|| format!("writing {}", path.display()))
        };
        for file in &self.files {
            match &file.content {
                Content::Dir => std::fs::create_dir(tree.join(&file.path))?,
                Content::File(bytes) => write(&file.path, file.mode, bytes)?,
                Content::Link(_) => bail!("/{}: a symlink", file.path),
            }
        }
        std::fs::create_dir(tree.join(crate::diskagent::TOOLS_DIR))?;
        for (path, mode, content) in crate::diskagent::TOOLS {
            write(path, mode, content.as_bytes())?;
        }
        let iso = work.join(SEED_DISK);
        vk_disk::iso9660::write_iso(&tree, &iso, &self.label, &Default::default())?;
        Ok(iso)
    }
}

/// An entry from a build context directory supplied to the installer.
#[derive(Debug, Clone, PartialEq)]
pub struct Extra {
    /// relative to that directory
    path: String,
    mode: u32,
    content: Content,
}

#[derive(Debug, Clone, PartialEq)]
enum Content {
    Dir,
    File(Vec<u8>),
    Link(String),
}

/// Limit the combined size of a stage's initrds. It can list any number, including repeats.
const MAX_INITRDS: u64 = 1 << 30;

/// Limit regular file contents because both the host and installer hold them in memory.
const MAX_EXTRAS: u64 = 256 << 20;

/// Collect `dir` within the build context, visiting parents first. Preserve symlinks
/// when `links` is set and reject them otherwise.
fn extras(context: &Path, dir: &str, links: bool) -> Result<Vec<Extra>> {
    let root = context
        .canonicalize()
        .with_context(|| format!("reading {}", context.display()))?;
    let top = root.join(dir).canonicalize().context("reading it")?;
    if !top.starts_with(&root) {
        bail!("it is outside the build context");
    }
    if !top.is_dir() {
        bail!("it is not a directory");
    }
    // From here on no link is followed: a name changed meanwhile cannot lead out of the context.
    let rel = top.strip_prefix(&root)?;
    let mut top = Dir::open(&root).with_context(|| format!("reading {}", root.display()))?;
    if !rel.as_os_str().is_empty() {
        top = top.dir(rel).context("reading it")?;
    }
    let mut extras = Vec::new();
    let mut room = MAX_EXTRAS;
    walk(&top, "", links, &mut extras, &mut room)?;
    if extras.is_empty() {
        bail!("it is empty");
    }
    Ok(extras)
}

/// Append entries under `prefix` to `extras`, charging file contents against `room`.
fn walk(
    dir: &Dir,
    prefix: &str,
    links: bool,
    extras: &mut Vec<Extra>,
    room: &mut u64,
) -> Result<()> {
    let mut entries = dir
        .entries()
        .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
        .with_context(|| format!("reading {}", dir.shown().display()))?;
    entries.sort_by(|a, b| a.name().cmp(b.name()));
    for entry in entries {
        let at = dir.at(entry.name());
        let reading = || format!("reading {at}");
        let name = entry
            .name()
            .to_str()
            .with_context(|| format!("{at}: its name is not UTF-8"))?;
        let path = format!("{prefix}{name}");
        if path == crate::diskagent::TOOLS_DIR {
            bail!("/{path} is where vk puts its own files: name it otherwise");
        }
        let (mode, content) = match entry.kind() {
            Kind::Dir => {
                extras.push(Extra {
                    path: path.clone(),
                    mode: 0o755,
                    content: Content::Dir,
                });
                let below = dir.dir(entry.name().as_ref()).with_context(reading)?;
                walk(&below, &format!("{path}/"), links, extras, room)?;
                continue;
            }
            Kind::Symlink if !links => bail!("{at} is a symlink, which it cannot hold"),
            Kind::Symlink => {
                let target = vk_fs::entry_in(dir.as_fd(), entry.name())
                    .with_context(reading)?
                    .link
                    .with_context(|| format!("{at} changed while it was read"))?;
                let target = target
                    .to_str()
                    .with_context(|| format!("{at}: its target is not UTF-8"))?;
                (0o777, Content::Link(target.to_string()))
            }
            Kind::File => {
                // Only a regular file, whatever the entry has become.
                let file = at.open().with_context(reading)?;
                // As in `COPY`, ignore permission bits that depend on the checkout's umask.
                let mode = crate::bundle::build::kept_mode(&file.metadata().with_context(reading)?);
                let mut bytes = Vec::new();
                file.take(*room + 1)
                    .read_to_end(&mut bytes)
                    .with_context(reading)?;
                *room = room
                    .checked_sub(bytes.len() as u64)
                    .with_context(|| format!("it holds more than {} MiB", MAX_EXTRAS >> 20))?;
                (mode, Content::File(bytes))
            }
            Kind::Other => bail!("{at} is neither a file, a directory nor a symlink"),
        };
        extras.push(Extra {
            path,
            mode,
            content,
        });
    }
    Ok(())
}

/// Hash each path, normalized mode, entry type and content for the install key.
fn extras_digest(extras: &[Extra]) -> String {
    let mut all = Sha256::new();
    for extra in extras {
        let (kind, content) = match &extra.content {
            Content::Dir => ("dir", &[][..]),
            Content::File(bytes) => ("file", &bytes[..]),
            Content::Link(target) => ("link", target.as_bytes()),
        };
        all.update(format!(
            "{:?} {:o} {kind} {}\n",
            extra.path,
            extra.mode,
            hex(&Sha256::digest(content))
        ));
    }
    hex(&all.finalize())
}

/// `extras` as a cpio archive, owned by root.
fn extras_archive(extras: &[Extra]) -> Result<Vec<u8>> {
    let mut cpio = vk_disk::cpio::CpioWriter::new(Vec::new());
    for extra in extras {
        match &extra.content {
            Content::Dir => cpio.dir(&extra.path, extra.mode)?,
            Content::File(bytes) => cpio.file_bytes(&extra.path, extra.mode, bytes)?,
            Content::Link(target) => cpio.symlink(&extra.path, target, (0, 0))?,
        }
    }
    Ok(cpio.finish()?)
}

impl Installer for Source {
    fn label(&self) -> &'static str {
        "iso"
    }

    fn pins(&self) -> Vec<&Pinned> {
        vec![&self.iso]
    }

    /// Include memory because Debian's partitioning recipes use it to size swap.
    fn install_key(&self, disk_size: u64, mem: &str) -> String {
        let mib = crate::run::parse_mem_mib(mem).unwrap_or_default();
        hex(&Sha256::digest(
            [
                "iso-install-v1",
                &self.iso.sha256,
                VK_ARGS,
                &format!("{:?}", crate::diskagent::TOOLS),
                &format!("{:?}", (&self.kernel, &self.initrds)),
                &self.append,
                &extras_digest(&self.initrd_dir),
                &match &self.seed {
                    Some(seed) => format!("{} {}", seed.label, extras_digest(&seed.files)),
                    None => String::new(),
                },
                &disk_size.to_string(),
                &mib.to_string(),
            ]
            .join("\0")
            .as_bytes(),
        ))
    }

    /// Only the base key depends on firmware. The installer boots directly.
    fn base_key(&self, install: &str) -> String {
        hex(&Sha256::digest(
            ["iso-base-v1", install, self.firmware()]
                .join("\0")
                .as_bytes(),
        ))
    }

    /// Keep the install after a failed first boot so the user can try different firmware.
    fn keeps_unsettled_install(&self) -> bool {
        true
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
        // Protect the cache entry from eviction before `local_or_fetched` looks it up.
        if !self.iso.is_here() {
            refs.reference(&media.dir.join("iso").join(&self.iso.sha256))?;
        }
        let iso = self.iso.local_or_fetched(
            media.dir,
            media.registry,
            media.approved,
            media.downloads,
        )?;
        let name = iso.path.display();
        // Pass the verified file descriptor to the VMM so replacing the path cannot redirect it.
        let file = iso.open_verified(media.dir)?;
        let image = IsoImage::open(file.try_clone()?).with_context(|| name.to_string())?;
        // Some installers automatically select the largest disk.
        if image.size() >= disk_size {
            bail!("{name} must be smaller than the disk it installs on: raise `# vk: disk=`");
        }
        // Declared before the guest, so it outlives it.
        let held = Inputs::make(scratch)?;
        let work = held.dir.shown().to_path_buf();
        let disk = &scratch.path().join(BUILT_DISK);
        let take = |path: &str, max: u64| -> Result<Vec<u8>> {
            let bytes = image
                .read(path, max)?
                .with_context(|| format!("{name} holds no {path}"))?;
            if bytes.is_empty() {
                bail!("{name}: {path} is empty");
            }
            Ok(bytes)
        };
        let kernel = work.join(KERNEL);
        let elf = crate::fullvm::extract_vmlinux(&take(&self.kernel, 256 << 20)?)
            .with_context(|| format!("{name}: {}", self.kernel))?;
        std::fs::write(&kernel, elf)?;
        let initrd = work.join(INITRD);
        let mut archives = Archives(std::fs::File::create(&initrd)?, 0);
        let mut room = MAX_INITRDS;
        for path in &self.initrds {
            let archive = take(path, room)?;
            room -= archive.len() as u64;
            archives.add(&archive)?;
        }
        archives.add(&extras_archive(&self.initrd_dir)?)?;
        archives.add(&crate::diskagent::tools_archive()?)?;
        drop(archives);
        let seed = match &self.seed {
            Some(seed) => Some(seed.disk(&work).context("making the --seed disk")?),
            None => None,
        };
        // The disk holds it now.
        held.remove_seed_tree();

        crate::qcow2::Qcow2Writer::create(disk, disk_size, 0o644)?.finish()?;
        let console = work.join(crate::run::CONSOLE_LOG);
        let cmdline = self.command_line();
        eprintln!(
            "virtkit: iso: installing {name} (console {})",
            console.display()
        );
        log::debug!("iso: {cmdline}");
        let mut disks = vec![
            Disk {
                // Sync once at the end. A host crash leaves an unusable partial install.
                sync: crate::vmm::DiskSync::None,
                ..Disk::overlay(disk.to_path_buf())
            },
            Disk::raw(format!("/proc/self/fd/{}", file.as_raw_fd()).into(), true),
        ];
        disks.extend(seed.map(|seed| Disk::raw(seed, true)));
        let mut guest = crate::uefi::Guest::boot_kernel(
            &work,
            "iso-install",
            disks,
            cpus,
            mem,
            crate::uefi::DirectKernel {
                kernel: kernel.clone(),
                initrd: initrd.clone(),
                cmdline,
                pass_fds: vec![file.as_raw_fd()],
            },
        )?;
        let started = Instant::now();
        let tail = || crate::run::tail(&console, 20);
        let mut log = Console::new(&console);
        // After reporting success or failure, the installer may continue or wait for input.
        let mut check = |guest: &crate::uefi::Guest| -> Result<bool> {
            guest.check_disks()?;
            log.read()?;
            if let Some(why) = &log.failed {
                bail!("the installation failed: {why}; see {}", console.display());
            }
            Ok(log.installed)
        };
        let mut seen = (0, 0);
        let mut moved = Instant::now();
        let mut said = Instant::now();
        while !guest.wait_poweroff(Duration::from_secs(5))? {
            check(&guest)?;
            let written = disk_written(disk)?;
            let now = (written, std::fs::metadata(&console).map_or(0, |m| m.len()));
            if now != seen {
                (seen, moved) = (now, Instant::now());
            }
            if now.1 > 0 {
                // Once the kernel writes to the console, remove the kernel and initrd
                // but keep the logs.
                held.remove([KERNEL, INITRD]);
            }
            if moved.elapsed() > INSTALL_STALL {
                bail!(
                    "the installer has done nothing for {} and has not powered off: it waits for \
                     an answer, which the stage must give it, or for someone at its end screen; \
                     see {}\n{}",
                    humantime(INSTALL_STALL),
                    console.display(),
                    tail()
                );
            }
            if started.elapsed() > INSTALL_TIMEOUT {
                bail!(
                    "the installer did not power off within {}; see {}\n{}",
                    humantime(INSTALL_TIMEOUT),
                    console.display(),
                    tail()
                );
            }
            if said.elapsed() >= Duration::from_secs(60) {
                said = Instant::now();
                eprintln!(
                    "virtkit: iso: installing, {:.1} GiB written in {}",
                    written as f64 / (1u64 << 30) as f64,
                    humantime(started.elapsed())
                );
            }
        }
        let installed = check(&guest)?;
        if !installed {
            bail!(
                "the installer ended without calling /{}/finish, which says that the \
                 installation is complete; see {}\n{}",
                crate::diskagent::TOOLS_DIR,
                console.display(),
                tail()
            );
        }
        std::fs::File::open(disk)?
            .sync_all()
            .with_context(|| format!("syncing {}", disk.display()))?;
        eprintln!(
            "virtkit: iso: installed in {}",
            humantime(started.elapsed())
        );
        Ok(())
    }

    /// Boot `disk` through the selected firmware, wait for systemd and shut down.
    /// vk sets no password.
    fn settle(&self, scratch: &Scratch, disk: &Path, cpus: u32, mem: &str) -> Result<String> {
        let work = scratch.make_dir("settle")?;
        eprintln!(
            "virtkit: iso: booting the installed system ({}, console {})",
            self.firmware(),
            work.join(crate::run::CONSOLE_LOG).display()
        );
        let started = Instant::now();
        let mut guest = crate::uefi::Guest::boot_with(
            &work,
            "iso-settle",
            vec![Disk::overlay(disk.to_path_buf())],
            cpus,
            mem,
            Vec::new(),
            Default::default(),
            self.bios.then(Default::default),
            crate::uefi::Agent::VkAgent,
        )?;
        let agent = Agent::of(&mut guest, "iso", BOOT_TIMEOUT).with_context(|| {
            format!(
                "the installed system did not come up through {}: it does not boot that way \
                 (`# vk: firmware=bios|uefi`), or its systemd does not start vk-agent",
                self.firmware()
            )
        })?;
        let mut look = || Starting::of(&agent, disk);
        let mut again = |left| Agent::of(&mut guest, "iso", left).map(drop);
        match wait_started(&mut look, &mut again, START_STALL, BOOT_TIMEOUT)? {
            Start::Done => {}
            Start::Failed => {
                let units = agent
                    .answer("systemctl --failed --no-legend --plain")
                    .unwrap_or_else(|e| format!("(not listed: {e:#})"));
                eprintln!(
                    "virtkit: warning: iso: units of the installed system failed to start:\n{}",
                    units.trim_end()
                );
            }
            Start::Stuck(units) => eprintln!(
                "virtkit: warning: iso: the installed system still waits to start {}; it is \
                 cached as it is",
                units.join(", ")
            ),
        }
        guest
            .shutdown_checked()
            .context("shutting the installed system down")?;
        eprintln!(
            "virtkit: iso: the installed system booted and shut down in {}",
            humantime(started.elapsed())
        );
        Ok(String::new())
    }

    fn record(&self, password: &str) -> serde_json::Value {
        let paths = |files: &[Extra]| files.iter().map(|e| e.path.clone()).collect::<Vec<_>>();
        serde_json::json!({
            "password": password,
            "iso": self.iso.sha256,
            "kernel": self.kernel,
            "initrds": self.initrds,
            "append": self.append,
            "initrd_dir": paths(&self.initrd_dir),
            "seed": self.seed.as_ref().map(|seed| (&seed.label, paths(&seed.files))),
            "firmware": self.firmware(),
        })
    }
}

/// How the installed system's first start went.
#[derive(Debug, PartialEq)]
enum Start {
    Done,
    /// systemd reports a degraded system with failed units
    Failed,
    /// units still pending when progress stalls or the timeout expires
    Stuck(Vec<String>),
}

/// Progress on the installed system's first boot.
struct Starting {
    /// systemd's word for it
    state: String,
    /// what it still has to start
    units: Vec<String>,
    /// host bytes allocated to the disk, including qcow2 metadata
    written: u64,
}

impl Starting {
    /// The outer error is the host's. The inner one is the guest's, which may only be restarting.
    fn of(agent: &Agent, disk: &Path) -> Result<Result<Starting>> {
        let written = disk_written(disk)?;
        Ok(agent.answer(START_STATE).map(|said| {
            let mut units: Vec<String> = said.lines().map(str::to_string).collect();
            let state = units.pop().unwrap_or_default();
            units.sort();
            Starting {
                state,
                units,
                written,
            }
        }))
    }
}

/// Let systemd finish first-boot setup before shutdown to avoid a partially configured
/// image. Poll `look` until startup completes, `timeout` expires or the pending jobs and
/// disk allocation stay unchanged for `stall`. A system or agent restart can interrupt
/// `look`. On the guest's error, `again` waits for the agent until the deadline or fails if the
/// guest is off. The host's error ends the wait ([`Starting::of`]).
fn wait_started(
    look: &mut dyn FnMut() -> Result<Result<Starting>>,
    again: &mut dyn FnMut(Duration) -> Result<()>,
    stall: Duration,
    timeout: Duration,
) -> Result<Start> {
    let mut wait = StartWait::new(Instant::now(), stall, timeout);
    let mut lost = false;
    loop {
        match look()? {
            Ok(now) => {
                if let Some(end) = wait.see(now, Instant::now()) {
                    return Ok(end);
                }
            }
            Err(e) => {
                let asking = "asking the installed system how its start goes";
                let left = wait.end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(e.context(asking));
                }
                if !std::mem::replace(&mut lost, true) {
                    eprintln!(
                        "virtkit: iso: the installed system did not answer, trying again: {e:#}"
                    );
                }
                again(left).with_context(|| format!("{asking}: {e:#}"))?;
                wait.moved = Instant::now();
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// When [`wait_started`] stops waiting.
struct StartWait {
    stall: Duration,
    end: Instant,
    seen: (Vec<String>, u64),
    moved: Instant,
}

impl StartWait {
    fn new(now: Instant, stall: Duration, timeout: Duration) -> StartWait {
        StartWait {
            stall,
            end: now + timeout,
            seen: (Vec::new(), 0),
            moved: now,
        }
    }

    /// Return the startup outcome if the observation at `at` shows completion or a stall.
    fn see(&mut self, now: Starting, at: Instant) -> Option<Start> {
        match now.state.as_str() {
            "running" => return Some(Start::Done),
            "degraded" => return Some(Start::Failed),
            _ => {}
        }
        let now = (now.units, now.written);
        if now != self.seen {
            (self.seen, self.moved) = (now, at);
        }
        let stuck = at.duration_since(self.moved) >= self.stall || at >= self.end;
        stuck.then(|| Start::Stuck(std::mem::take(&mut self.seen.0)))
    }
}

/// An initrd made of archives in unpack order, with its length so far. The kernel expects each
/// uncompressed archive to start on a four-byte boundary.
struct Archives<W: Write>(W, usize);

impl<W: Write> Archives<W> {
    fn add(&mut self, archive: &[u8]) -> Result<()> {
        let start = self.1.next_multiple_of(4);
        self.0.write_all(&[0; 3][..start - self.1])?;
        self.0.write_all(archive)?;
        self.1 = start + archive.len();
        Ok(())
    }
}

/// The work directory of an install. Dropping it removes what the installer booted from, up to
/// gigabytes, and keeps the logs, or removes it whole if there are none. Best effort: a sweep
/// clears a leftover.
struct Inputs<'a> {
    scratch: &'a Scratch,
    dir: Dir,
}

impl Inputs<'_> {
    const NAME: &'static str = "install";

    /// Private: the stage's files can hold password hashes, and lose their own mode here.
    fn make(scratch: &Scratch) -> Result<Inputs<'_>> {
        scratch.make_dir_with(Inputs::NAME, 0o700)?;
        let dir = scratch.dir().dir(Inputs::NAME.as_ref())?;
        Ok(Inputs { scratch, dir })
    }

    fn remove<const N: usize>(&self, names: [&str; N]) {
        for name in names {
            let _ = self.dir.at(name).unlink();
        }
    }

    fn remove_seed_tree(&self) {
        if let Ok(tree) = self.dir.dir(SEED_TREE.as_ref()) {
            let _ = vk_fs::remove_tree_in(self.dir.as_fd(), SEED_TREE.as_ref(), tree.as_fd());
        }
    }
}

impl Drop for Inputs<'_> {
    fn drop(&mut self) {
        self.remove([KERNEL, INITRD, SEED_DISK]);
        self.remove_seed_tree();
        // Fails if it holds logs.
        let _ = self.scratch.dir().at(Inputs::NAME).rmdir();
    }
}

/// Watch the installer's console for the lines written by `finish` and `fail`.
struct Console {
    path: PathBuf,
    /// byte offset of the next read
    at: u64,
    /// prefix of the current unfinished line
    line: Vec<u8>,
    installed: bool,
    failed: Option<String>,
}

impl Console {
    /// Maximum bytes retained per line.
    const LINE: usize = 4 << 10;

    fn new(path: &Path) -> Console {
        Console {
            path: path.to_path_buf(),
            at: 0,
            line: Vec::new(),
            installed: false,
            failed: None,
        }
    }

    /// Read only the bytes appended since the last call: none before the VMM creates the log.
    fn read(&mut self) -> Result<()> {
        let context = || format!("reading {}", self.path.display());
        let mut log = match std::fs::File::open(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            log => log.with_context(context)?,
        };
        log.seek(SeekFrom::Start(self.at)).with_context(context)?;
        let mut piece = vec![0; 64 << 10];
        loop {
            let read = log
                .read(&mut piece)
                .with_context(|| format!("reading {}", self.path.display()))?;
            if read == 0 {
                return Ok(());
            }
            self.at += read as u64;
            for byte in &piece[..read] {
                match byte {
                    b'\n' => self.end_line(),
                    byte if self.line.len() < Console::LINE => self.line.push(*byte),
                    _ => {}
                }
            }
        }
    }

    fn end_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        let line = line.trim_ascii();
        self.installed |= line == crate::diskagent::INSTALLED.as_bytes();
        if self.failed.is_none()
            && let Some(why) = line.strip_prefix(crate::diskagent::FAILED.as_bytes())
        {
            self.failed = Some(String::from_utf8_lossy(why).into_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "39ede51524a38ee6cb0045036b10fe0e90b291b144ddc583e7ba09ab5a709020";

    fn flags(given: &[(&str, &str)]) -> Vec<(String, String)> {
        let own = |(k, v): &(&str, &str)| (k.to_string(), v.to_string());
        given.iter().map(own).collect()
    }

    /// A stage with the flags it must have, and `more`.
    fn source_in(context: &Path, more: &[(&str, &str)], firmware: Option<&str>) -> Result<Source> {
        let image = format!("iso:iso/a.iso@sha256:{DIGEST}");
        let given = [&[("kernel", "/k"), ("initrd", "/i.gz")], more].concat();
        Ok(Source::of_stage(&image, &flags(&given), firmware, context)?.unwrap())
    }

    fn source(more: &[(&str, &str)], firmware: Option<&str>) -> Result<Source> {
        source_in(Path::new("/ctx"), more, firmware)
    }

    #[test]
    fn a_stage_names_its_iso_installer_and_firmware() {
        let plain = source(&[], None).unwrap();
        assert_eq!(plain.iso.path, Path::new("/ctx/iso/a.iso"));
        assert_eq!(plain.command_line(), VK_ARGS);
        assert!(plain.bios && plain.seed.is_none());
        let uefi = source(&[("append", " a=1 b=\"2 3\" ")], Some("uefi")).unwrap();
        assert_eq!(uefi.command_line(), format!("{VK_ARGS} a=1 b=\"2 3\""));
        assert!(!uefi.bios);
        for (more, firmware, want) in [
            (&[][..], Some("uefi-secboot"), "expected bios or uefi"),
            (&[("append", "a\nb")], None, "cannot hold newlines"),
            (&[("kernel", "/k")], None, "--kernel given twice"),
            (&[("drivers", "x")], None, "unknown flag --drivers"),
            // Not the whole context.
            (&[("initrd-dir", "")], None, "--initrd-dir needs a value"),
            (&[("seed", " ")], None, "--seed needs a value"),
            (&[("seed-label", "A")], None, "needs --seed"),
        ] {
            let err = format!("{:#}", source(more, firmware).unwrap_err());
            assert!(err.contains(want), "{err}");
        }
        let image = format!("iso:a.iso@sha256:{DIGEST}");
        let of = |image: &str, given: &[(&str, &str)]| {
            Source::of_stage(image, &flags(given), None, Path::new("/"))
        };
        for (given, want) in [
            (&[("initrd", "/i")][..], "--kernel=<path> must name"),
            (&[("kernel", "/k")], "--initrd=<path> must name"),
            (&[("kernel", "k"), ("initrd", "/i")], "an absolute path"),
            (&[("kernel", "/k"), ("initrd", "/i,j")], "an absolute path"),
        ] {
            let err = format!("{:#}", of(&image, given).unwrap_err());
            assert!(err.contains(want), "{err}");
        }
        assert!(of("debian:12", &[]).unwrap().is_none());
        assert!(of("iso:a.iso", &[("kernel", "/k"), ("initrd", "/i")]).is_err());
    }

    #[test]
    fn the_install_is_keyed_by_what_it_reads_and_the_base_by_its_firmware() {
        let size = 40 << 30;
        let plain = source(&[], None).unwrap();
        let key = plain.install_key(size, "4G");
        assert_ne!(key, plain.install_key(size + 1, "4G"));
        assert_eq!(key, plain.install_key(size, "4096M"));
        assert_ne!(key, plain.install_key(size, "8G"));
        let change = |change: &dyn Fn(&mut Source)| {
            let mut other = plain.clone();
            change(&mut other);
            other.install_key(size, "4G")
        };
        assert_ne!(key, change(&|s| s.append = "a=1".into()));
        assert_ne!(key, change(&|s| s.kernel = "/k2".into()));
        assert_ne!(key, change(&|s| s.initrds.push("/i2".into())));
        assert_ne!(key, change(&|s| s.iso.sha256 = "0".repeat(64)));
        // Where the ISO is does not count.
        assert_eq!(key, change(&|s| s.iso.path = "/elsewhere.iso".into()));
        // One install, a base for each firmware.
        let uefi = source(&[], Some("uefi")).unwrap();
        assert_eq!(key, uefi.install_key(size, "4G"));
        assert_ne!(plain.base_key(&key), uefi.base_key(&key));
    }

    #[test]
    fn a_directory_for_the_installer_is_taken_as_it_is_and_keyed_by_its_content() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = std::env::temp_dir().join(format!("vk-iso-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ctx);
        let hooks = ctx.join("d-i/usr/lib/finish-install.d");
        std::fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("50site");
        std::fs::write(&hook, "#!/bin/sh\n").unwrap();
        let chmod = |mode| {
            std::fs::set_permissions(&hook, PermissionsExt::from_mode(mode)).unwrap();
        };
        chmod(0o755);
        std::fs::write(ctx.join("d-i/preseed.cfg"), "d-i x/y string z\n").unwrap();
        let of = |flag: &str, dir: &str| source_in(&ctx, &[(flag, dir)], None);
        let size = 40 << 30;
        let key = |flag: &str| of(flag, "d-i").unwrap().install_key(size, "4G");

        // The same files on a disk are another install, and so is another label.
        assert_ne!(key("seed"), key("initrd-dir"));
        let labelled = [("seed", "d-i"), ("seed-label", "OEMDRV")];
        let labelled = source_in(&ctx, &labelled, None).unwrap();
        assert_ne!(labelled.install_key(size, "4G"), key("seed"));
        let iso = labelled.seed.unwrap().disk(&ctx).unwrap();
        let image = IsoImage::open(std::fs::File::open(iso).unwrap()).unwrap();
        for (path, want) in [
            ("/preseed.cfg", "d-i x/y string z\n"),
            ("/usr/lib/finish-install.d/50site", "#!/bin/sh\n"),
            ("/vk/finish", crate::diskagent::TOOLS[0].2),
        ] {
            let held = image.read(path, 1 << 20).unwrap();
            assert_eq!(held.as_deref(), Some(want.as_bytes()), "{path}");
        }

        std::os::unix::fs::symlink("50site", hooks.join("51site")).unwrap();
        let err = format!("{:#}", of("seed", "d-i").unwrap_err());
        assert!(err.contains("51site is a symlink"), "{err}");
        let source = of("initrd-dir", "d-i").unwrap();
        let files = &source.initrd_dir;
        let paths: Vec<_> = files.iter().map(|e| (&*e.path, e.mode)).collect();
        assert_eq!(paths[0].0, "preseed.cfg");
        assert!(paths.contains(&("usr/lib/finish-install.d/50site", 0o755)));
        let at = |path: &str| paths.iter().position(|(p, _)| *p == path).unwrap();
        assert!(at("usr") < at("usr/lib") && at("usr/lib") < at("usr/lib/finish-install.d"));
        let link = &files[at("usr/lib/finish-install.d/51site")];
        assert_eq!(link.content, Content::Link("50site".into()));
        let archive = extras_archive(files).unwrap();
        assert!(archive.windows(9).any(|w| w == b"#!/bin/sh"));

        let first = key("initrd-dir");
        // Another umask's checkout is the same.
        chmod(0o775);
        assert_eq!(first, key("initrd-dir"));
        chmod(0o644);
        assert_ne!(first, key("initrd-dir"));
        chmod(0o755);
        std::fs::write(&hook, "#!/bin/ash\n").unwrap();
        assert_ne!(first, key("initrd-dir"));

        // The context itself, or a directory a link inside it leads to.
        assert_eq!(
            source_in(&ctx.join("d-i"), &[("initrd-dir", ".")], None)
                .unwrap()
                .initrd_dir,
            of("initrd-dir", "d-i").unwrap().initrd_dir
        );
        std::os::unix::fs::symlink("d-i/usr", ctx.join("alias")).unwrap();
        assert_eq!(
            of("initrd-dir", "alias").unwrap().initrd_dir,
            of("initrd-dir", "d-i/usr").unwrap().initrd_dir
        );

        std::fs::create_dir_all(ctx.join("own/vk")).unwrap();
        std::fs::create_dir(ctx.join("empty")).unwrap();
        for (dir, want) in [
            ("own", "/vk is where vk puts its own files"),
            ("empty", "it is empty"),
            ("..", "outside the build context"),
            ("d-i/preseed.cfg", "not a directory"),
            ("absent", "--initrd-dir=absent"),
        ] {
            let err = format!("{:#}", of("initrd-dir", dir).unwrap_err());
            assert!(err.contains(want), "{dir}: {err}");
        }
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn an_archive_follows_the_initrd_where_the_kernel_looks_for_it() {
        let mut initrd = Archives(Vec::new(), 0);
        for archive in [&b"gzip!"[..], b"0707", b"07070", b"0707"] {
            initrd.add(archive).unwrap();
        }
        assert_eq!(initrd.0, b"gzip!\x00\x00\x00070707070\x00\x00\x000707");
    }

    #[test]
    fn a_first_boot_is_waited_for_until_it_is_done_or_stuck() {
        let seconds = Duration::from_secs;
        // What each look sees, and when.
        let wait = |looks: &[(u64, &str, &[&str], u64)]| {
            let start = Instant::now();
            let mut wait = StartWait::new(start, seconds(10), seconds(60));
            let mut ends = looks.iter().map(|(at, state, units, written)| {
                let now = Starting {
                    state: state.to_string(),
                    units: units.iter().map(|u| u.to_string()).collect(),
                    written: *written,
                };
                wait.see(now, start + seconds(*at))
            });
            let last = ends
                .by_ref()
                .take(looks.len() - 1)
                .position(|e| e.is_some());
            assert_eq!(last, None, "{looks:?}");
            ends.next().unwrap()
        };
        let init: &[&str] = &["init.service"];
        let stuck = Some(Start::Stuck(vec!["init.service".to_string()]));
        assert_eq!(
            wait(&[(0, "starting", init, 1), (9, "running", &[], 1)]),
            Some(Start::Done)
        );
        assert_eq!(wait(&[(0, "degraded", &[], 1)]), Some(Start::Failed));
        // Fewer units or more written is progress.
        assert_eq!(
            wait(&[
                (0, "starting", &["a", "init.service"], 1),
                (9, "starting", init, 1),
                (18, "starting", init, 2),
                (27, "starting", init, 2),
                (28, "starting", init, 2),
            ]),
            stuck
        );
        let busy: Vec<_> = (0..=10).map(|n| (n * 6, "starting", init, n)).collect();
        assert_eq!(wait(&busy), stuck);
    }

    /// A first boot that restarts the system, or its agent, breaks a connection.
    #[test]
    fn a_first_boot_that_loses_its_agent_is_waited_for_until_the_guest_is_off() {
        let minute = Duration::from_secs(60);
        let running = || Starting {
            state: "running".into(),
            units: Vec::new(),
            written: 1,
        };
        let mut looks = 0;
        let mut look = || {
            looks += 1;
            match looks {
                1 => Ok(Err(anyhow::anyhow!("connection reset"))),
                _ => Ok(Ok(running())),
            }
        };
        let mut agains = 0;
        let mut again = |left: Duration| {
            agains += 1;
            assert!(left <= minute);
            Ok(())
        };
        let start = wait_started(&mut look, &mut again, minute, minute).unwrap();
        assert_eq!((start, looks, agains), (Start::Done, 2, 1));

        let mut lost = || Ok(Err(anyhow::anyhow!("connection reset")));
        let mut off = |_| bail!("the guest powered off");
        let err = wait_started(&mut lost, &mut off, minute, minute).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("connection reset") && err.contains("the guest powered off"),
            "{err}"
        );
        // Past the deadline nothing is waited for.
        let mut never = |_| unreachable!();
        let err = wait_started(&mut lost, &mut never, minute, Duration::ZERO).unwrap_err();
        assert!(format!("{err:#}").contains("connection reset"), "{err:#}");
        // Nor for an error of the host.
        let mut broken = || bail!("no such disk");
        let err = wait_started(&mut broken, &mut never, minute, minute).unwrap_err();
        assert!(format!("{err:#}").contains("no such disk"), "{err:#}");
    }

    #[test]
    fn a_file_swapped_for_a_link_or_a_fifo_is_not_read() {
        let tmp = crate::testtmp::Scratch::dir("iso-extras-swap");
        std::fs::write(tmp.join("secret"), "secret").unwrap();
        let dir = tmp.join("d-i");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, "x").unwrap();
        let hooks = vk_fs::Hooks::new();
        let (link, target) = (file.clone(), tmp.join("secret"));
        // Between the listing and the opening.
        hooks.once(vk_fs::dir::hook::PARENT, move || {
            std::fs::remove_file(&link)?;
            std::os::unix::fs::symlink(&target, &link)
        });
        let read = |dir: Dir| {
            let mut extras = Vec::new();
            walk(&dir, "", true, &mut extras, &mut MAX_EXTRAS.clone()).map(|()| extras)
        };
        let err = read(Dir::open(&dir).unwrap().with_hooks(hooks)).unwrap_err();
        assert!(format!("{err:#}").contains("reading"), "{err:#}");
        std::fs::remove_file(&file).unwrap();
        // Opening it would wait for a writer.
        let fifo = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let err = read(Dir::open(&dir).unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("neither a file"), "{err:#}");
    }

    /// Fail before the installer boots. Return the error and the names left beside the disk.
    fn failed_install(kernel: &str, initrd: &str) -> (String, Vec<std::ffi::OsString>) {
        let tmp = crate::testtmp::Scratch::dir("iso-failed-install");
        let tree = tmp.join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("k"), kernel).unwrap();
        std::fs::write(tree.join("i.gz"), initrd).unwrap();
        std::fs::create_dir(tmp.join("seed")).unwrap();
        std::fs::write(tmp.join("seed/ks.cfg"), "rootpw hash").unwrap();
        let mut source = source_in(&tmp, &[("seed", "seed")], None).unwrap();
        source.iso.path = tmp.join("a.iso");
        vk_disk::iso9660::write_iso(&tree, &source.iso.path, "T", &Default::default()).unwrap();
        source.iso.sha256 = crate::bundle::media::sha256_file(&source.iso.path).unwrap();

        let cache = tmp.join("root/winiso");
        let entry = cache.join("install").join("ab".repeat(32));
        let refs = crate::bundle::cache::Refs::default();
        refs.reference(&entry).unwrap();
        let scratch = refs.scratch(&entry).unwrap();
        // An existing disk forces failure at the last step before boot.
        std::fs::write(scratch.path().join(BUILT_DISK), "").unwrap();
        let media = MediaSource {
            dir: &cache,
            registry: Err(crate::bundle::media::NO_REGISTRY),
            approved: None,
            downloads: &crate::build::add::Fetch::offline(),
        };
        let err = source
            .install(&scratch, 1 << 30, 1, "1G", media, &refs)
            .unwrap_err();
        scratch.dir().at(BUILT_DISK).unlink().unwrap();
        (format!("{err:#}"), names(scratch.path()))
    }

    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        let entries = std::fs::read_dir(dir).unwrap();
        entries.map(|e| e.unwrap().file_name()).collect()
    }

    #[test]
    fn a_failed_install_keeps_nothing_it_would_have_booted_from() {
        for (kernel, initrd, want) in [
            ("\x7fELF", "initrd", BUILT_DISK),
            ("\x7fELF", "", "/i.gz is empty"),
            ("", "initrd", "/k is empty"),
        ] {
            let (err, left) = failed_install(kernel, initrd);
            assert!(err.contains(want), "{err}");
            // Not even its directory, so the scratch goes too.
            assert!(left.is_empty(), "{err}: {left:?}");
        }
    }

    #[test]
    fn an_install_ends_with_only_its_logs() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::testtmp::Scratch::dir("iso-inputs");
        let entry = tmp.join("root/winiso/install").join("ab".repeat(32));
        let refs = crate::bundle::cache::Refs::default();
        refs.reference(&entry).unwrap();
        let scratch = refs.scratch(&entry).unwrap();
        let inputs = Inputs::make(&scratch).unwrap();
        let work = scratch.path().join("install");
        let mode = std::fs::metadata(&work).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::create_dir(work.join(SEED_TREE)).unwrap();
        for name in [KERNEL, INITRD, SEED_DISK, "seed/ks.cfg", "console.log"] {
            std::fs::write(work.join(name), "").unwrap();
        }
        drop(inputs);
        assert_eq!(names(&work), ["console.log"]);
    }

    #[test]
    fn the_installers_last_word_is_found_as_its_log_grows() {
        use crate::diskagent::{FAILED, INSTALLED};
        let path = std::env::temp_dir().join(format!("vk-iso-console-{}", std::process::id()));
        let read = |pieces: &[&str]| {
            std::fs::write(&path, "").unwrap();
            let mut console = Console::new(&path);
            let mut log = std::fs::File::options().append(true).open(&path).unwrap();
            for piece in pieces {
                log.write_all(piece.as_bytes()).unwrap();
                console.read().unwrap();
            }
            (console.installed, console.failed)
        };
        let long = "x".repeat(3 * Console::LINE);
        let (start, end) = INSTALLED.split_at(12);
        assert_eq!(
            read(&["\x1b[1;1Hfinishing\r\n", start, end, "\r\nbye"]),
            (true, None)
        );
        let failed = format!("{long}\n{FAILED}no room\r\n{FAILED}later\n");
        assert_eq!(read(&[&failed]), (false, Some("no room".to_string())));
        for log in [
            "",
            &format!("+ echo {FAILED}\n"),
            &format!("+ {INSTALLED}\n"),
        ] {
            assert_eq!(read(&[log]), (false, None), "{log:?}");
        }
        let _ = std::fs::remove_file(&path);
        // The VMM creates it: nothing to read until then.
        let mut console = Console::new(&path);
        console.read().unwrap();
        std::fs::write(&path, format!("{INSTALLED}\n")).unwrap();
        console.read().unwrap();
        assert!(console.installed);
        let _ = std::fs::remove_file(&path);
    }
}
