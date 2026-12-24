//! Build Linux bundles from `FROM iso:` ([`linux`]) and Windows bundles from Dockerfiles.
//! Each Windows stage builds on `FROM winiso:` ([`crate::winiso`]), an
//! earlier stage or a bundle an earlier build wrote, and each `RUN` or `COPY` is a layer — a
//! qcow2 overlay over the one before, cached by its parent and the instruction — made by booting
//! the guest on it, acting through qemu-ga ([`crate::winexec`]) and powering it off cleanly.
//! `ENV`, `WORKDIR` and `SHELL` shape the `RUN` steps after them. `# vk: disk=` sizes a
//! `winiso:` stage's install, `# vk: generalize=on` ends the stage with sysprep,
//! `# vk: activate=online` starts it by activating Windows, and
//! `# vk: firmware=uefi-secboot` enrolls Microsoft's Secure Boot keys. The result
//! is a bundle `vk run` boots, which records its layer so another Dockerfile can build `FROM` it
//! against the same build cache: the record names the layer, and only the cache that made it
//! holds its disk.
//!
//! As Docker does on Windows, a shell-form `RUN` is the program line `<SHELL> <text>` (by
//! default `cmd /S /C <text>`), and runs as qemu-ga does, as SYSTEM. Its exit code 3010 or 1641
//! asks for a restart (`--reboot=auto`); `--reboot=always|never` overrides. A step has no
//! network unless its `RUN` says `--network=default`. `CMD` is the image's provisioning, which
//! the bundle records; `ENTRYPOINT` is refused.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::hex;
use crate::build::interp;
use crate::build::parser::{self, Cmdline, Instruction};
use crate::qga::Client;
use crate::vmm::Disk;
use crate::wincache::Lookup;
use crate::winiso::{Installer, flag};
use vk_ro_img::ChunkDirs;

mod linux;

pub use linux::DEFAULT_SHELL as LINUX_SHELL;

pub use linux::kept_mode;

/// The shell of a shell-form `RUN`, as Docker's on Windows.
const DEFAULT_SHELL: [&str; 3] = ["cmd", "/S", "/C"];

/// The disk a `FROM winiso:` or `FROM iso:` stage installs onto.
const DEFAULT_DISK: u64 = 40 << 30;

/// How long a booting guest has for its qemu-ga to answer: generous, as a loaded host's
/// nested Windows 11 can take most of 15 minutes per boot, and a guest that powers off is
/// noticed within half a minute anyway.
const AGENT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// How long sysprep has to generalize the image and power the guest off.
const SYSPREP_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// A bundle's record of the layer it boots.
pub const LAYER_RECORD: &str = "layer.json";

/// The version of the [`LAYER_RECORD`] format this build writes and reads.
const LAYER_RECORD_VERSION: u64 = 1;

/// The step's Windows licensing result ([`crate::wineval::Evaluation`]), stored in its layer
/// directory.
const EVALUATION: &str = "evaluation.json";

/// Does [`build`] produce a bundle for `text`? A stage must install from `winiso:` or
/// `iso:`, target Windows or start from a bundle in `context`.
pub fn builds_bundle(text: &str, context: &Path) -> Result<bool> {
    Ok(parser::parse(text)?.instructions.iter().any(|i| match i {
        Instruction::From(f) => {
            names_windows(f)
                || f.image.starts_with(crate::iso::SCHEME)
                || layer_record(&context.join(&f.image)).is_some()
        }
        _ => false,
    }))
}

/// Whether a stage of the Dockerfile `text` installs Windows or targets a Windows platform,
/// by its text alone: [`builds_bundle`] for Windows without looking for a bundle on disk.
pub fn installs_windows(text: &str) -> Result<bool> {
    Ok(parser::parse(text)?.instructions.iter().any(|i| match i {
        Instruction::From(f) => names_windows(f),
        _ => false,
    }))
}

/// Whether a stage of the Dockerfile `text` installs from an `iso:` image.
pub fn installs_linux(text: &str) -> Result<bool> {
    Ok(parser::parse(text)?
        .instructions
        .iter()
        .any(|i| matches!(i, Instruction::From(f) if f.image.starts_with(crate::iso::SCHEME))))
}

fn names_windows(f: &parser::From) -> bool {
    f.image.starts_with(crate::winiso::SCHEME)
        || f.platform
            .as_deref()
            .is_some_and(|p| p.starts_with("windows"))
}

/// The vCPUs and memory a Windows build's guests get unless a stage says otherwise:
/// `[build] cpus` and `mem`, else 4 and 4G.
pub fn default_size() -> (u32, String) {
    (
        crate::build::configured_build_cpus().unwrap_or(4),
        crate::build::configured_build_mem().unwrap_or_else(|| "4G".to_string()),
    )
}

/// Reject bundle bases. For `FROM` paths, including `winiso:`, `iso:` and drivers, reject
/// absolute paths, `..` and symlinks leading outside `context`. A CI job's `FROM` must never
/// probe the host's files, nor build on a bundle: its layer record names a layer by key alone,
/// which would hand the job any layer of the host's cache or the registry, another project's
/// included. A path naming nothing there is left alone: an image reference, or a medium
/// fetched by its digest. The build resolves these paths again; the checkout is the job's own
/// and does not change while it prepares, so what is checked here is what is built.
pub fn check_confined(text: &str, context: &Path) -> Result<()> {
    let root = context
        .canonicalize()
        .with_context(|| format!("resolving {}", context.display()))?;
    for instruction in parser::parse(text)?.instructions {
        let Instruction::From(from) = instruction else {
            continue;
        };
        let mut paths = Vec::new();
        if let Some(iso) = from.image.strip_prefix(crate::winiso::SCHEME) {
            let drivers = from
                .extra_flags
                .iter()
                .filter(|(k, _)| DRIVER_FLAGS.contains(&k.as_str()))
                .map(|(_, v)| v.as_str());
            paths.extend(std::iter::once(iso).chain(drivers).filter_map(medium_path));
        } else if let Some(iso) = from.image.strip_prefix(crate::iso::SCHEME) {
            // All builds confine `--initrd-dir=` and `--seed=` to the build context.
            paths.extend(medium_path(iso));
        } else {
            paths.push(from.image.as_str());
        }
        for path in paths {
            let p = Path::new(path);
            if p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
                bail!(
                    "FROM {}: {path} leads outside the build context",
                    from.image
                );
            }
            let joined = root.join(p);
            if joined.symlink_metadata().is_ok() {
                inside(&root, &joined).with_context(|| format!("FROM {}", from.image))?;
                if layer_record(&joined).is_some() {
                    bail!(
                        "FROM {}: a CI job's image builds on a winiso: or iso: medium or an \
                         earlier stage, not on a bundle",
                        from.image
                    );
                }
            }
        }
    }
    Ok(())
}

/// The media a stage's `from` installs from: its ISO and its drivers.
fn media_specs(from: &mut parser::From) -> impl Iterator<Item = Medium<'_>> {
    let scheme = [crate::winiso::SCHEME, crate::iso::SCHEME]
        .into_iter()
        .find(|s| from.image.starts_with(s));
    let drivers = (from.extra_flags.iter_mut())
        .filter(move |(k, _)| {
            scheme == Some(crate::winiso::SCHEME) && DRIVER_FLAGS.contains(&k.as_str())
        })
        .map(|(_, v)| ("", v));
    scheme
        .map(|scheme| (scheme, &mut from.image))
        .into_iter()
        .chain(drivers)
}

/// A scheme and the word holding it, then the medium.
type Medium<'a> = (&'static str, &'a mut String);

/// The flags of a `winiso:` stage naming driver ISOs.
const DRIVER_FLAGS: [&str; 2] = ["drivers", "serial-rng-drivers"];

/// List pipeline media for `target` in Dockerfile `text`, stripping `pipeline/`.
/// Files used only in unrelated stages may be absent.
pub fn pipeline_files(text: &str, target: Option<&str>) -> Result<Vec<String>> {
    let mut stages = stages(parser::parse(text)?)?;
    let target = target_index(&stages, target)?;
    let mut paths = Vec::new();
    for stage in built_for(&stages, target) {
        let media = media_specs(&mut stages[stage].from);
        paths.extend(media.filter_map(|(scheme, word)| {
            crate::winiso::pipeline_path(&word[scheme.len()..]).map(str::to_string)
        }));
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// The stage `target` and those it builds on.
fn built_for(stages: &[Stage], target: usize) -> Vec<usize> {
    let parent = |stage: &usize| named_stage(stages, *stage, &stages[*stage].from.image);
    std::iter::successors(Some(target), parent).collect()
}

/// Pin what the stage `target` installs from the job's pipeline to the digests in `pins`.
fn pin_pipeline_files(
    stages: &mut [Stage],
    target: usize,
    pins: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<()> {
    for stage in built_for(stages, target) {
        let stage = &mut stages[stage];
        let what = format!("FROM {}", stage.from.image);
        for (scheme, word) in media_specs(&mut stage.from) {
            let mut spec = word[scheme.len()..].to_string();
            crate::winiso::pin_pipeline(&mut spec, pins).with_context(|| what.clone())?;
            *word = format!("{scheme}{spec}");
        }
    }
    Ok(())
}

/// The files of a CI job's pipeline a build may install from.
#[derive(Clone)]
pub struct PipelineMedia {
    pub space: crate::space::Space,
    /// The sha256 of each file the build installs from ([`pipeline_files`]).
    pub pins: std::collections::BTreeMap<String, String>,
}

/// Return the local path of a pinned medium, or `None` for a URL or a pipeline's file.
fn medium_path(spec: &str) -> Option<&str> {
    if crate::winiso::pipeline_path(spec).is_some() {
        return None;
    }
    let path = spec.rsplit_once("@sha256:").map_or(spec, |(path, _)| path);
    (!parser::is_url(path)).then_some(path)
}

/// What to build.
#[derive(Clone)]
pub struct Options {
    pub dockerfile: PathBuf,
    pub context: PathBuf,
    pub target: Option<String>,
    /// The bundle directory to write.
    pub out: PathBuf,
    pub cpus: u32,
    pub mem: String,
    /// `RUN --network=default`: `None` refuses it, `All` allows everything, and `Allow`
    /// enforces the allowlist through the step's switch, as for Linux steps.
    pub net: crate::build::BuildNet,
    /// `--reinstall`: install each `winiso:` stage again, under new cache keys.
    pub reinstall: bool,
    /// The build cache registry the hosts share layers through ([`crate::wincache`]); `None`
    /// keeps them on this host.
    pub registry: Option<crate::config::Registry>,
    /// Registry for fetching install media by digest, or the error to report when a needed
    /// medium is absent from both the build context and media cache.
    pub media_registry: Result<crate::config::Registry, String>,
    /// The only media digests a medium outside the build context may have, for a placed job
    /// ([`crate::winiso::MediaSource::approved`]); `None` for any.
    pub approved_media: Option<Vec<String>>,
    /// The files of the job's pipeline the Dockerfile installs from; `None` outside a CI job.
    pub pipeline: Option<PipelineMedia>,
    /// The local scope whose Windows cache holds this build's layers, bases and installs
    /// ([`scope_root`]); `None` for the unscoped cache. Media stay in the unscoped cache.
    pub scope: Option<String>,
    /// The directories to read the pulled layers of its views from, held since an earlier build
    /// that stands on them too.
    pub chunk_dirs: ChunkDirs,
    /// Whether to take layers from the build cache. When false, the build still locks and
    /// pushes its own layers and fetches install media.
    pub pull_layers: bool,
    /// The most vCPUs and MiB of memory a build guest may have, whatever the Dockerfile's
    /// `# vk:` lines ask: a CI runner's ceilings. `None` leaves them as asked.
    pub ceiling: Option<(u32, u64)>,
}

/// A stage as it builds: its current layer and what its later `RUN`s inherit. A bundle
/// records it (`layer.json`) so another Dockerfile can build `FROM` the bundle: its key, shell,
/// `ENV`, `WORKDIR` and `CMD`; the disk is the cache's for that key, and the password is the
/// bundle's `admin-password`. The bundle builds only against the cache that made it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Layer {
    #[serde(skip)]
    pub disk: PathBuf,
    pub key: String,
    /// Administrator password. Empty for Linux, where vk sets no password.
    #[serde(skip)]
    pub password: String,
    pub shell: Vec<String>,
    pub env: Vec<(String, String)>,
    pub workdir: Option<String>,
    /// The image's `CMD`, as the Windows command line a service runs at each start (its
    /// provisioning: hostname, address, domain join).
    #[serde(default)]
    pub provision: Option<String>,
    /// `# vk: firmware=uefi-secboot`: the image's machines, and the build's
    /// guests, start with Microsoft's Secure Boot keys enrolled. Inherited by a stage built on
    /// this one. The image does not carry the build guest's variables: each machine starts from
    /// the template. The variables are kept and checked on the host (`vk-uefi-vars`), out of the
    /// guest's reach, and Windows' db and dbx updates apply; without SMM, what remains open to
    /// the guest's kernel is the firmware itself.
    #[serde(default)]
    pub secure_boot: bool,
    /// `# vk: tpm=on`: the image's machines have a TPM 2.0, each its own. The build's guests
    /// have none: Windows could seal something to a TPM that ends with its step (Windows 11's
    /// automatic device encryption does, leaving an image no machine can boot). Inherited by a
    /// stage built on this one.
    #[serde(default)]
    pub tpm: bool,
    /// `FROM winiso:` selects vk's paravirtual BIOS for BIOS-only editions.
    /// Derived stages inherit this setting.
    #[serde(default)]
    pub bios: bool,
    /// With `bios`, select NT 5's platform (`VmSpec::bios_nt5`) for Windows Server 2003.
    /// Derived stages inherit this flag. Older vk versions ignore it, so builds on
    /// these layers bugcheck at boot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nt5: bool,
    /// The image runs Linux, installed from an `iso:` image ([`linux`]). Derived stages
    /// inherit this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub linux: bool,
    /// Variables set by `ENV` since the last step, still to be made machine-wide.
    #[serde(skip)]
    pub unsaved_env: Vec<(String, String)>,
    /// `WORKDIR` changed since the last step: the directory is still to be created.
    #[serde(skip)]
    pub unmade_workdir: bool,
    /// Sysprep made this layer: its next step deletes the answer file the generalize step left.
    #[serde(default)]
    pub generalized: bool,
    /// A registry-only layer: [`ensure`] pulls it into `disk` when a step builds on it or a
    /// bundle boots it.
    #[serde(skip)]
    pub pending: Option<Pending>,
}

/// A layer the build cache registry holds and this host has not pulled yet.
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    /// The manifest digest recorded at lookup, unaffected by later pushes to its tag but
    /// subject to registry retention.
    digest: String,
    /// A Windows install's base layer, pulled with its record, or a step's.
    base: bool,
}

/// A layer this build found in the build cache and then could not take: it could not be
/// pulled, or this host has it by then from another install, whose password is not the one
/// the build went on with. Too late to make it here in its place, as the layers on it were
/// taken on its account: [`build`] starts over taking no layer from the registry.
#[derive(Debug)]
struct PullFailed {
    key: String,
    why: &'static str,
}

impl PullFailed {
    fn new(key: &str, why: &'static str) -> PullFailed {
        PullFailed {
            key: key.to_string(),
            why,
        }
    }
}

impl std::fmt::Display for PullFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "layer {}, which this build found in the build cache: {}",
            &self.key[..12],
            self.why
        )
    }
}

impl std::error::Error for PullFailed {}

/// Pull `layer` if it is still only in the registry ([`Pending`]), so its disk is here. A
/// layer found here by then is taken as it is, unless its password is not the registry's,
/// which the build has already used.
fn ensure(
    layer: &mut Layer,
    cache: &Path,
    registry: Option<&crate::config::Registry>,
    refs: &Refs,
) -> Result<()> {
    // Kept until pulled: a failed pull leaves the layer pending, so it fails as one again.
    let Some(pending) = layer.pending.clone() else {
        return Ok(());
    };
    let rg = registry.context("a layer pending from the registry with no registry")?;
    if pending.base {
        let winiso = cache.join("winiso");
        crate::winiso::pull_base(rg, &winiso, &layer.key, &pending.digest, refs)
            .map_err(|e| e.context(PullFailed::new(&layer.key, "could not be pulled")))?;
        let base = crate::winiso::read_base(&winiso.join("settled").join(&layer.key), &layer.key)?
            .context("a pulled base without its record")?;
        if base.password != layer.password {
            return Err(PullFailed::new(&layer.key, "this host has another install of it").into());
        }
        layer.disk = base.disk;
    } else {
        let dir = cache.join("layers").join(&layer.key);
        if !crate::wincache::has(&dir, "complete")?
            && !pull_step(rg, cache, &layer.key, &pending.digest, refs)?
        {
            return Err(PullFailed::new(&layer.key, "could not be pulled").into());
        }
        if crate::wincache::password(&dir)?.is_some_and(|p| p != layer.password) {
            return Err(PullFailed::new(&layer.key, "this host has another install of it").into());
        }
        layer.disk = crate::wincache::layer_disk(&dir)?;
    }
    refs.reference_chain(cache, &layer.disk)?;
    layer.pending = None;
    Ok(())
}

struct Stage {
    from: parser::From,
    body: Vec<Instruction>,
}

impl Stage {
    fn label(&self, index: usize) -> String {
        self.from
            .as_name
            .clone()
            .unwrap_or_else(|| index.to_string())
    }

    /// The value of the `# vk:` Windows directive `name` above the stage's `FROM`.
    fn directive(&self, name: &str) -> Option<&str> {
        self.from
            .guest
            .windows
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Resolve installation media against `context`. Derived stages return `None`.
    fn install(&self, context: &Path) -> Result<Option<Install>> {
        let (image, flags) = (&self.from.image, &self.from.extra_flags);
        if let Some(source) = crate::winiso::Source::of_stage(image, flags, context)? {
            return Ok(Some(Install::Windows(source)));
        }
        let firmware = self.directive("firmware");
        let source = crate::iso::Source::of_stage(image, flags, firmware, context)?;
        Ok(source.map(Install::Linux))
    }
}

/// What a stage's `FROM` installs.
enum Install {
    Windows(crate::winiso::Source),
    Linux(crate::iso::Source),
}

impl Install {
    fn installer(&self) -> &dyn Installer {
        match self {
            Install::Windows(source) => source,
            Install::Linux(source) => source,
        }
    }

    /// Turn the installed base into the stage's first layer.
    fn layer(&self, base: crate::winiso::Base) -> Layer {
        let (bios, nt5, linux) = match self {
            Install::Windows(source) => (source.bios(), source.nt5(), false),
            Install::Linux(source) => (source.bios, false, true),
        };
        let shell: &[&str] = if linux {
            &linux::DEFAULT_SHELL
        } else {
            &DEFAULT_SHELL
        };
        Layer {
            disk: base.disk,
            key: base.key,
            password: base.password,
            pending: base.pending.map(|digest| Pending { digest, base: true }),
            shell: shell.iter().map(|s| s.to_string()).collect(),
            env: Vec::new(),
            workdir: None,
            provision: None,
            secure_boot: false,
            tpm: false,
            bios,
            nt5,
            linux,
            unsaved_env: Vec::new(),
            unmade_workdir: false,
            generalized: false,
        }
    }
}

/// Stage `index` runs Linux if it installs from `iso:` or inherits Linux from an earlier
/// stage or a bundle in `context`.
fn runs_linux(stages: &[Stage], index: usize, context: &Path) -> bool {
    let image = &stages[index].from.image;
    if let Some(parent) = named_stage(stages, index, image) {
        return runs_linux(stages, parent, context);
    }
    image.starts_with(crate::iso::SCHEME)
        || layer_record(&context.join(image)).is_some_and(|record| record["linux"] == true)
}

/// Check whether the selected `target` runs Linux, following its base stages ([`runs_linux`]).
pub fn target_runs_linux(text: &str, target: Option<&str>, context: &Path) -> Result<bool> {
    let stages = stages(parser::parse(text)?)?;
    Ok(runs_linux(&stages, target_index(&stages, target)?, context))
}

/// Find the stage named `name` before `index`.
fn named_stage(stages: &[Stage], index: usize, name: &str) -> Option<usize> {
    stages[..index]
        .iter()
        .position(|s| s.from.as_name.as_deref() == Some(name))
}

fn stages(df: parser::Dockerfile) -> Result<Vec<Stage>> {
    let mut stages: Vec<Stage> = Vec::new();
    for instruction in df.instructions {
        match (
            literal(instruction, df.escape, df.escape_declared)?,
            stages.last_mut(),
        ) {
            (Instruction::From(from), _) => stages.push(Stage {
                from,
                body: Vec::new(),
            }),
            (other, Some(stage)) => stage.body.push(other),
            (other, None) => bail!("{} before the first FROM", parser::keyword_of(&other)),
        }
    }
    Ok(stages)
}

/// Remove quotes from COPY paths, ENV pairs and WORKDIR. Windows builds reject variable
/// references in these words because they do no substitution.
///
/// Unless the file declares its `escape`, they also reject an unquoted escape with nothing to
/// escape: `C:\tools` would silently become `C:tools`. So would `"C:\\tools"` in a JSON `COPY`,
/// whose decoded elements lose their escapes too, as in BuildKit. `ADD` is left as written
/// for [`check_stage`] to refuse.
fn literal(instruction: Instruction, escape: char, declared: bool) -> Result<Instruction> {
    let word = |what: &str, text: &str| {
        let Some(word) = interp::literal_word(text, escape)? else {
            bail!("{what} {text}: variable substitution is not supported in such a build");
        };
        if !declared && interp::drops_escape(text, escape)? {
            bail!(
                "{what} {text}: `{escape}` is the escape character, so this would become `{word}`; \
                 write `/`, or put \"# escape=`\" on the first line of the Dockerfile and \
                 continue lines with ` too"
            );
        }
        Ok(word)
    };
    Ok(match instruction {
        Instruction::Copy(mut copy) if copy.add.is_none() => {
            for path in copy.sources.iter_mut().chain([&mut copy.dest]) {
                *path = word("COPY", path)?;
            }
            Instruction::Copy(copy)
        }
        Instruction::Env(pairs) => Instruction::Env(
            pairs
                .into_iter()
                .map(|(key, value)| {
                    let key = word("ENV", &key)?;
                    let value = word(&format!("ENV {key}"), &value)?;
                    Ok((key, value))
                })
                .collect::<Result<_>>()?,
        ),
        Instruction::Workdir(dir) => Instruction::Workdir(word("WORKDIR", &dir)?),
        other => other,
    })
}

/// The stage `target` names (its `AS` name or index), or the last one.
fn target_index(stages: &[Stage], target: Option<&str>) -> Result<usize> {
    match target {
        Some(t) => stages
            .iter()
            .position(|s| s.from.as_name.as_deref() == Some(t))
            .or_else(|| t.parse::<usize>().ok().filter(|i| *i < stages.len()))
            .with_context(|| format!("no stage {t:?}")),
        None => stages.len().checked_sub(1).context("no FROM"),
    }
}

/// The least memory, in MiB, a Windows guest installs and runs with.
pub const WINDOWS_MIN_MIB: u64 = 2048;

/// The vCPUs and memory of a stage's guests: its `# vk:` line's, else the build's, held under
/// the build's [`Options::ceiling`]. Under a ceiling (a CI job's build), a size below what
/// Windows needs is rejected up front to avoid a hard-to-diagnose installer failure.
/// This minimum applies only to Windows.
fn guest_size(stage: &Stage, opts: &Options, linux: bool) -> Result<(u32, String)> {
    let guest = &stage.from.guest;
    let cpus = guest.cpus.unwrap_or(opts.cpus);
    let mem = stage_mem(stage, &opts.mem);
    let mib = crate::run::parse_mem_mib(&mem).with_context(|| format!("invalid mem {mem:?}"))?;
    let Some((max_cpus, max_mib)) = opts.ceiling else {
        return Ok((cpus, mem));
    };
    if !linux && max_mib < WINDOWS_MIN_MIB {
        bail!(
            "this runner's guests get at most {max_mib}M, less than the {WINDOWS_MIN_MIB}M \
             Windows needs"
        );
    }
    if !linux && mib < WINDOWS_MIN_MIB {
        bail!("mem {mem}: less than the {WINDOWS_MIN_MIB}M Windows needs");
    }
    if mib > max_mib {
        return Ok((cpus.min(max_cpus), format!("{max_mib}M")));
    }
    Ok((cpus.min(max_cpus), mem))
}

/// The vCPUs and memory the bundle `dockerfile`'s stage `target` builds boots with: its
/// `# vk: cpus=`/`mem=`, else `cpus`/`mem`: what [`build`] sizes before applying its ceiling,
/// which the caller applies instead.
pub fn target_size(
    dockerfile: &Path,
    target: Option<&str>,
    (cpus, mem): (u32, &str),
) -> Result<(u32, String)> {
    let text = std::fs::read_to_string(dockerfile)
        .with_context(|| format!("reading {}", dockerfile.display()))?;
    let stages =
        stages(parser::parse(&text)?).with_context(|| format!("{}", dockerfile.display()))?;
    let stage = &stages[target_index(&stages, target)?];
    Ok((stage.from.guest.cpus.unwrap_or(cpus), stage_mem(stage, mem)))
}

/// The memory of `stage`'s guests: its `# vk: mem=`, else `mem`.
fn stage_mem(stage: &Stage, mem: &str) -> String {
    stage
        .from
        .guest
        .mem
        .clone()
        .unwrap_or_else(|| mem.to_string())
}

/// Build `opts` and write its bundle.
/// Returns the references on the cache entries the bundle stands on, and only those, for a
/// caller that must keep them past the build ([`crate::wincache::gc`]), with the directories a
/// VM over the bundle reads its chunks from.
pub fn build(opts: &Options) -> Result<crate::wincache::HeldEntries> {
    match build_with(opts) {
        Err(e) if opts.pull_layers && e.chain().any(|c| c.is::<PullFailed>()) => {
            eprintln!(
                "virtkit: warning: {e:#}; building again, taking no layer from the build cache"
            );
            // A `--reinstall` has counted its reinstall already: the keys it made stay.
            build_with(&Options {
                pull_layers: false,
                reinstall: false,
                ..opts.clone()
            })
        }
        built => built,
    }
}

/// The Windows cache for local scope `scope`, under the unscoped cache at `shared`.
/// It isolates a placed job's layers, bases and installs, using the unscoped cache's layout.
pub fn scope_root(shared: &Path, scope: &str) -> PathBuf {
    shared.join(SCOPES).join(scope)
}

/// Under the host's Windows cache: one cache per local scope ([`scope_root`]).
pub const SCOPES: &str = "scopes";

/// [`build`], once.
fn build_with(opts: &Options) -> Result<crate::wincache::HeldEntries> {
    let text = std::fs::read_to_string(&opts.dockerfile)
        .with_context(|| format!("reading {}", opts.dockerfile.display()))?;
    let mut stages =
        stages(parser::parse(&text)?).with_context(|| format!("{}", opts.dockerfile.display()))?;
    let target = target_index(&stages, opts.target.as_deref())
        .with_context(|| format!("{}", opts.dockerfile.display()))?;
    let pins = opts.pipeline.as_ref().map(|p| &p.pins);
    pin_pipeline_files(&mut stages, target, pins)
        .with_context(|| format!("{}", opts.dockerfile.display()))?;
    let shared = crate::run::windows_cache()?;
    let cache = match &opts.scope {
        Some(scope) => scope_root(&shared, scope),
        None => shared.clone(),
    };
    let media_dir = shared.join("winiso");
    let downloads = crate::build::add::Fetch::for_build(opts.net.clone(), None);
    let media = crate::winiso::MediaSource {
        dir: &media_dir,
        registry: opts.media_registry.as_ref().map_err(String::as_str),
        approved: opts.approved_media.as_deref(),
        downloads: &downloads,
        space: opts.pipeline.as_ref().map(|p| &p.space),
    };
    let started = Instant::now();
    let refs = Refs::with_dirs(opts.chunk_dirs.clone());
    let mut build = Build {
        opts,
        cache: &cache,
        media,
        built: HashMap::new(),
        reinstalled: Vec::new(),
        refs: &refs,
    };
    let mut layer = build_stage(&mut build, &stages, target, true)?;
    ensure(&mut layer, &cache, opts.registry.as_ref(), &refs)?;
    if opts.reinstall && build.reinstalled.is_empty() {
        eprintln!(
            "virtkit: warning: --reinstall: the target builds on no `FROM winiso:` or `iso:` stage; \
             nothing was installed again"
        );
    }
    let (cpus, mem) = guest_size(&stages[target], opts, layer.linux)?;
    let evaluation = read_evaluation(&cache.join("layers").join(&layer.key));
    write_bundle(&layer, cpus, &mem, evaluation, &opts.out)?;
    // A cached layer keeps its original evaluation or activation deadline.
    if let Some(warning) = evaluation.warning(crate::vms::unix_now()) {
        eprintln!("virtkit: warning: {warning}");
    }
    eprintln!(
        "virtkit: built {} in {}s",
        opts.out.display(),
        started.elapsed().as_secs()
    );
    // Taken while the build's own are still held, so the bundle's chain is never unreferenced.
    let bundle = Refs::with_dirs_of(&refs);
    bundle.reference_chain(&cache, &layer.disk)?;
    Ok(bundle.into_held())
}

/// Refuse what `stage` asks for that a Windows build does not do, before anything boots.
fn check_stage(stage: &Stage, context: &Path, no_network: bool) -> Result<()> {
    let from = &stage.from;
    if from.guest.egress.is_some() {
        bail!("`# vk: allow-ip` and `allow-name` do not apply to a Windows build yet");
    }
    let winiso =
        crate::winiso::Source::of_stage(&from.image, &from.extra_flags, context)?.is_some();
    let generalize = stage.directive("generalize") == Some("on");
    for (key, value) in &from.guest.windows {
        match key.as_str() {
            "disk" if !winiso => bail!("`# vk: disk` sizes a winiso: stage's install only"),
            "disk" => {
                disk_size(value)?;
            }
            "generalize" if !matches!(value.as_str(), "on" | "off") => {
                bail!("`# vk: generalize={value}`: expected on or off")
            }
            "generalize" => {}
            "activate" if !matches!(value.as_str(), "online" | "off") => {
                bail!("`# vk: activate={value}`: expected online or off")
            }
            "activate" if value == "online" && no_network => {
                bail!("`# vk: activate=online`: --build-net none forbids it")
            }
            // Sysprep would discard the activation it follows.
            "activate" if value == "online" && generalize => {
                bail!("`# vk: activate=online` does not apply to a stage that says generalize=on")
            }
            "activate" => {}
            "firmware" if !matches!(value.as_str(), "uefi" | "uefi-secboot") => {
                bail!("`# vk: firmware={value}`: expected uefi or uefi-secboot")
            }
            "firmware" => {}
            "tpm" if !matches!(value.as_str(), "on" | "off") => {
                bail!("`# vk: tpm={value}`: expected on or off")
            }
            "tpm" => {}
            // Parsed for the Windows build, which does not act on them yet.
            _ => bail!("`# vk: {key}` is not supported yet"),
        }
    }
    if !winiso && let Some((name, _)) = from.extra_flags.first() {
        bail!(
            "FROM {}: --{name} applies to a winiso: stage only",
            from.image
        );
    }
    for instruction in &stage.body {
        match instruction {
            Instruction::Run(run) => {
                reboot_mode(run)?;
                if network_mode(run)? && no_network {
                    bail!("RUN --network=default: --build-net none forbids it");
                }
            }
            Instruction::Copy(copy) => {
                if copy.add.is_some() {
                    bail!("ADD is not supported in a Windows build");
                }
                if copy.from.is_some() {
                    bail!("COPY --from is not supported in a Windows build yet");
                }
                if copy.chown.is_some() || copy.chmod.is_some() || copy.link {
                    bail!("COPY --chown, --chmod and --link do not apply to a Windows build");
                }
            }
            Instruction::Other { name, args } if name == "SHELL" => {
                shell(args)?;
            }
            Instruction::Other { name, .. } if name == "ONBUILD" => {
                bail!("{name} is not supported in a Windows build")
            }
            Instruction::Arg { name, .. } => {
                bail!("ARG {name}: a Windows build takes no build arguments")
            }
            Instruction::User(user) => {
                bail!("USER {user}: a Windows build runs every step as SYSTEM, through qemu-ga")
            }
            Instruction::Entrypoint(_) => {
                bail!("ENTRYPOINT: a Windows image provisions with CMD alone")
            }
            _ => {}
        }
    }
    Ok(())
}

/// The install disk `# vk: disk=<size>` asks for, in bytes: 20G or more.
fn disk_size(size: &str) -> Result<u64> {
    crate::run::parse_mem_mib(size)
        .filter(|&mib| mib >= 20 << 10)
        .and_then(|mib| mib.checked_mul(1 << 20))
        .with_context(|| format!("`# vk: disk={size}`: expected a size of at least 20G"))
}

/// The `SHELL` instruction's arguments as the shell's argv.
fn shell(args: &str) -> Result<Vec<String>> {
    match serde_json::from_str::<Vec<String>>(args.trim()) {
        Ok(argv) if !argv.is_empty() => Ok(argv),
        _ => bail!("SHELL {args}: expected a non-empty JSON array"),
    }
}

/// A `RUN`'s `--reboot` (`auto` by default), refusing the flags a Windows build does not take.
fn reboot_mode(run: &parser::Run) -> Result<&str> {
    if !run.mounts.is_empty() || run.security.is_some() {
        bail!("RUN --mount and --security do not apply to a Windows build");
    }
    // Its command line is a batch file's line, which a heredoc's newlines would end.
    if run.heredoc.is_some() {
        bail!("RUN heredocs are not supported in a Windows build");
    }
    if let Some((name, _)) = run.extra_flags.iter().find(|(k, _)| k != "reboot") {
        bail!("RUN --{name}: a Windows build takes --reboot only");
    }
    if run.extra_flags.len() > 1 {
        bail!("RUN --reboot given twice");
    }
    match flag(&run.extra_flags, "reboot").unwrap_or("auto") {
        reboot @ ("auto" | "always" | "never") => Ok(reboot),
        reboot => bail!("RUN --reboot={reboot}: expected auto, always or never"),
    }
}

/// Whether a `RUN` has a network: none unless it says `--network=default`.
fn network_mode(run: &parser::Run) -> Result<bool> {
    match run.network.as_deref() {
        None | Some("none") => Ok(false),
        Some("default") => Ok(true),
        Some(other) => bail!("RUN --network={other}: expected default or none"),
    }
}

/// Whether a `RUN` that exited `code` restarts the guest, under its `--reboot`; `None` when it
/// failed.
fn wants_restart(reboot: &str, code: i32) -> Option<bool> {
    match (reboot, code) {
        ("always", 0) | ("auto", 3010 | 1641) => Some(true),
        (_, 0) => Some(false),
        _ => None,
    }
}

/// What one `vk build` keeps across the stages it builds.
struct Build<'a> {
    opts: &'a Options,
    /// The layer cache.
    cache: &'a Path,
    /// Where install media come from.
    media: crate::winiso::MediaSource<'a>,
    /// The stages built so far, by index.
    built: HashMap<usize, Layer>,
    /// Original keys of installs already repeated by `--reinstall` in this build.
    reinstalled: Vec<String>,
    /// The cache entries this build uses, referenced against [`crate::wincache::gc`].
    refs: &'a Refs,
}

/// The cache entries a build references, held until it ends or its caller lets them go.
type Refs = crate::wincache::Refs;

/// Build stage `index` of `stages`, and the stages it builds on, into a layer. The `target`
/// stage's last step also asks Windows how long it keeps working (see [`crate::wineval`]).
fn build_stage(b: &mut Build, stages: &[Stage], index: usize, target: bool) -> Result<Layer> {
    if let Some(layer) = b.built.get(&index) {
        return Ok(layer.clone());
    }
    let (opts, cache) = (b.opts, b.cache);
    let stage = &stages[index];
    let label = stage.label(index);
    if matches!(opts.net, crate::build::BuildNet::Declared { .. }) {
        bail!("--build-net declared does not apply to such a build yet");
    }
    let no_network = matches!(opts.net, crate::build::BuildNet::None);
    let linux = runs_linux(stages, index, &opts.context);
    if linux {
        linux::check_stage(stage, &opts.context, no_network)
    } else {
        check_stage(stage, &opts.context, no_network)
    }
    .with_context(|| format!("stage {label}"))?;
    let (cpus, mem) = guest_size(stage, opts, linux)?;
    let bundle = opts.context.join(&stage.from.image);
    let mut layer = if let Some(install) = stage.install(&opts.context)? {
        let disk = match stage.directive("disk") {
            Some(size) => disk_size(size)?,
            None => DEFAULT_DISK,
        };
        // Once per install: a second stage on the same one builds on the new install.
        let key = install.installer().install_key(disk, &mem);
        let reinstall = opts.reinstall && !b.reinstalled.contains(&key);
        if reinstall {
            b.reinstalled.push(key);
        }
        let base = crate::winiso::base(
            install.installer(),
            disk,
            cpus,
            &mem,
            &cache.join("winiso"),
            b.media,
            reinstall,
            opts.registry.as_ref(),
            opts.pull_layers,
            b.refs,
        )?;
        install.layer(base)
    } else if let Some(parent) = named_stage(stages, index, &stage.from.image) {
        build_stage(b, stages, parent, false)?
    } else if layer_record(&bundle).is_some() {
        warn_evaluation(&bundle, &format!("FROM {}", stage.from.image));
        bundle_layer(
            &bundle,
            cache,
            opts.registry.as_ref().filter(|_| opts.pull_layers),
            b.refs,
        )
        .with_context(|| format!("FROM {}", stage.from.image))?
    } else {
        bail!(
            "FROM {}: this stage starts from winiso:, iso:, an earlier stage or a bundle such \
             a build wrote",
            stage.from.image
        );
    };
    if layer.pending.is_none() {
        b.refs.reference_chain(cache, &layer.disk)?;
    }
    if !layer.linux {
        machine_directives(stage, &mut layer)?;
    }
    let steps = Steps {
        cpus,
        mem: &mem,
        cache,
        registry: opts.registry.as_ref(),
        pull: opts.pull_layers,
        net: &opts.net,
        refs: b.refs,
        evaluation: false,
    };
    if layer.linux {
        linux::apply(&mut layer, stage, &label, &opts.context, &steps)?;
        b.built.insert(index, layer.clone());
        return Ok(layer);
    }
    // A generalized image carries no clock of its own: each machine starts a new grace.
    let generalized = stage.directive("generalize") == Some("on");
    let last = (target && !generalized).then(|| last_step(&stage.body));
    if stage.directive("activate") == Some("online") {
        eprintln!("virtkit: [{label}] activate (online)");
        // Record licensing here in case a later stage adds no layer of its own.
        let steps = &Steps {
            evaluation: true,
            ..steps
        };
        activate_step(
            &mut layer,
            steps,
            crate::vms::unix_now(),
            |layer, material| {
                step(layer, material, steps, true, |ga, _, _| {
                    let allowlist = !matches!(steps.net, crate::build::BuildNet::All);
                    crate::wineval::activate(ga, allowlist)
                })
            },
        )?;
    }
    for (n, instruction) in stage.body.iter().enumerate() {
        let what = format!("[{label} {}/{}]", n + 1, stage.body.len());
        let steps = &Steps {
            evaluation: last == Some(n),
            ..steps
        };
        match instruction {
            Instruction::Env(pairs) => {
                for (k, v) in pairs {
                    layer.env.retain(|(name, _)| !name.eq_ignore_ascii_case(k));
                    layer.env.push((k.clone(), v.clone()));
                    layer.unsaved_env.push((k.clone(), v.clone()));
                }
            }
            Instruction::Workdir(dir) => {
                layer.workdir = Some(absolute(dir, layer.workdir.as_deref()));
                layer.unmade_workdir = true;
            }
            Instruction::Other { name, args } if name == "SHELL" => layer.shell = shell(args)?,
            Instruction::Run(run) => run_step(&mut layer, run, &what, steps)?,
            Instruction::Copy(copy) => copy_step(&mut layer, copy, &what, &opts.context, steps)?,
            Instruction::Cmd(cmd) => layer.provision = provision(&layer.shell, cmd),
            // Recorded by the image's run config in a later step; nothing to build.
            _ => {}
        }
    }
    if generalized {
        // Its step also makes the stage's last ENV and WORKDIR. Generalizing an image built
        // FROM a generalized one runs sysprep again, which Windows allows a limited number of
        // times (its rearm count).
        eprintln!("virtkit: [{label}] generalize (sysprep)");
        // The key includes the answer and password: each bundle supplies its own password,
        // so different passwords produce different layers.
        let answer = generalize_answer(&layer.password);
        step(
            &mut layer,
            &format!("GENERALIZE\0{answer}"),
            &steps,
            false,
            |ga, _, vm| generalize(ga, &answer, vm),
        )?;
        layer.generalized = true;
    } else if !layer.unsaved_env.is_empty() || layer.unmade_workdir {
        // As Docker keeps a stage's last ENV and WORKDIR in its image.
        eprintln!("virtkit: [{label}] saving ENV and WORKDIR");
        let steps = &Steps {
            evaluation: last == Some(stage.body.len()),
            ..steps
        };
        step(&mut layer, "SAVE", steps, false, |_, _, _| Ok(()))?;
    }
    b.built.insert(index, layer.clone());
    Ok(layer)
}

/// Builds that first activate an evaluation here restart its clock and invalidate later layers
/// at each new period.
const ACTIVATE_PERIOD: u64 = 30 * 24 * 60 * 60;

/// Two prior periods cover a full period of failed renewals. A 180-day Server evaluation
/// first activated in either period still has more than 90 days left.
const ACTIVATE_FALLBACK_PERIODS: u64 = 2;

/// Cache material for the activation step in the current [`ACTIVATE_PERIOD`]. The parent key
/// staggers renewals across installs and gives hosts building the same parent the same phase.
fn activate_material(parent: &str, now: u64) -> String {
    // Use the first eight hex digits of the SHA-256 layer key, or zero if they cannot be read.
    let phase = parent
        .get(..8)
        .and_then(|head| u64::from_str_radix(head, 16).ok())
        .unwrap_or(0)
        % ACTIVATE_PERIOD;
    format!("ACTIVATE\0online\0{}", (now + phase) / ACTIVATE_PERIOD)
}

/// Try the current activation layer first on every build. If making it fails, even at guest
/// boot, warn with the cause and try the newest cached activation from the previous
/// [`ACTIVATE_FALLBACK_PERIODS`] periods. This lets builds continue through activation outages.
fn activate_step(
    layer: &mut Layer,
    steps: &Steps,
    now: u64,
    attempt: impl FnOnce(&mut Layer, &str) -> Result<()>,
) -> Result<()> {
    let Err(e) = attempt(layer, &activate_material(&layer.key, now)) else {
        return Ok(());
    };
    let Some(previous) = (1..=ACTIVATE_FALLBACK_PERIODS)
        .map(|back| activate_material(&layer.key, now.saturating_sub(back * ACTIVATE_PERIOD)))
        .find(|material| has_step(layer, material, steps))
    else {
        return Err(e);
    };
    eprintln!("virtkit: warning: {e:#}; building on a previous activation instead");
    step(layer, &previous, steps, true, |_, _, _| {
        bail!("the previous activation is gone from the cache")
    })
}

/// Look for the step on `layer` locally and, when pulls are enabled, in the shared cache.
fn has_step(layer: &Layer, material: &str, steps: &Steps) -> bool {
    let key = step_key(layer, material);
    let here = crate::wincache::has(&steps.cache.join("layers").join(&key), "complete");
    // One that cannot be read cannot be built on, here or in the registry.
    let Ok(here) = here else {
        return false;
    };
    here || steps.pull
        && steps
            .registry
            .is_some_and(|rg| matches!(remote_step(rg, &key), Lookup::Found(_)))
}

/// Which of `body`'s instructions makes a stage's last layer: its last `RUN` or `COPY`, or
/// `body.len()` for the step saving an `ENV` or `WORKDIR` after it.
fn last_step(body: &[Instruction]) -> usize {
    let saved = |i: &Instruction| matches!(i, Instruction::Env(_) | Instruction::Workdir(_));
    match body
        .iter()
        .rposition(|i| matches!(i, Instruction::Run(_) | Instruction::Copy(_)))
    {
        Some(n) if !body[n..].iter().any(saved) => n,
        _ => body.len(),
    }
}

/// The evaluation a step recorded in its layer directory `dir`; none if it recorded none.
fn read_evaluation(dir: &Path) -> crate::wineval::Evaluation {
    crate::wincache::read(dir, EVALUATION)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// The evaluation the bundle at `dir` records; none if it records none.
fn bundle_evaluation(dir: &Path) -> crate::wineval::Evaluation {
    layer_record(dir)
        .and_then(|record| serde_json::from_value(record).ok())
        .unwrap_or_default()
}

/// Warn, as `what`, when the bundle at `dir` records an evaluation past or near its end.
pub fn warn_evaluation(dir: &Path, what: &str) {
    if let Some(warning) = bundle_evaluation(dir).warning(crate::vms::unix_now()) {
        eprintln!("virtkit: warning: {what}: {warning}");
    }
}

/// Resolve the bundle's [`LAYER_RECORD`] in `dir` to a layer in `cache`, pulling from `registry`
/// if needed. The record names a layer key, not a file, so a bundle cannot supply an arbitrary
/// backing disk.
fn bundle_layer(
    dir: &Path,
    cache: &Path,
    registry: Option<&crate::config::Registry>,
    refs: &Refs,
) -> Result<Layer> {
    let mut layer = read_layer(dir)?;
    let step = cache.join("layers").join(&layer.key);
    let settled = cache.join("winiso").join("settled").join(&layer.key);
    // Each referenced before it is looked at, so a sweep cannot take it between the two.
    layer.disk = if refs
        .reference(&step)
        .and_then(|()| crate::wincache::has(&step, "complete"))?
    {
        crate::wincache::layer_disk(&step)?
    } else if let Some(disk) = refs
        .reference(&settled)
        .and_then(|()| crate::winiso::cached_base(&cache.join("winiso"), &layer.key))?
    {
        disk
    } else if let Some(rg) = registry
        && let Some(remote) = match remote_step(rg, &layer.key) {
            Lookup::Found(remote) => Some(remote),
            Lookup::Missing => None,
            Lookup::Failed => bail!(
                "its layer {}: looking it up in the build cache failed",
                &layer.key[..12]
            ),
        }
        && pull_step(rg, cache, &layer.key, &remote.digest, refs)?
    {
        crate::wincache::layer_disk(&step)?
    } else {
        bail!(
            "its layer {} is gone from the build cache; build it again",
            &layer.key[..12]
        );
    };
    if layer.linux {
        return Ok(layer);
    }
    let password = dir.join("admin-password");
    layer.password = std::fs::read_to_string(&password)
        .with_context(|| format!("reading {}", password.display()))?
        .trim()
        .to_string();
    // The layer this host has under the key records the password of its own install, which
    // is not the bundle's when either came from another host.
    if let Some(found) = layer.disk.parent() {
        if let Some(password) = crate::wincache::password(found)? {
            layer.password = password;
        } else if let Some(base) = crate::winiso::read_base(found, &layer.key)
            .with_context(|| format!("reading the base record of layer {}", &layer.key[..12]))?
        {
            layer.password = base.password;
        }
    }
    Ok(layer)
}

/// The layer the bundle `dir` records ([`LAYER_RECORD`]), checked but without its disk or
/// password.
pub(crate) fn read_layer(dir: &Path) -> Result<Layer> {
    let record = dir.join(LAYER_RECORD);
    let value = layer_record(dir).with_context(|| format!("{}: no layer", record.display()))?;
    if value["version"].as_u64() != Some(LAYER_RECORD_VERSION) {
        bail!(
            "{}: version {} is not one this vk reads",
            record.display(),
            value["version"]
        );
    }
    let layer: Layer =
        serde_json::from_value(value).with_context(|| format!("{}", record.display()))?;
    if layer.key.len() != 64
        || !layer
            .key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("{}: not a layer key: {:?}", record.display(), layer.key);
    }
    // Steps pass ENV to batch files, as `vk exec --env` does.
    if let Some((k, v)) = layer
        .env
        .iter()
        .find(|(k, v)| !layer.linux && !crate::winexec::valid_var(k, v))
    {
        bail!(
            "{}: ENV {k}={v:?}: a Windows guest's variables cannot hold quotes or newlines",
            record.display()
        );
    }
    Ok(layer)
}

/// What a service needs from a bundle's layer record: the image's provisioning and the
/// directory it runs in.
#[derive(Debug, Default)]
pub struct Provisioning {
    pub provision: Option<String>,
    pub workdir: Option<String>,
    /// The image runs Linux.
    pub linux: bool,
    /// For Linux, vk records `ENV` in the bundle without changing the installed environment.
    pub env: Vec<(String, String)>,
}

/// Read provisioning from the layer record in `dir`. Without a record from `vk build`,
/// the bundle has no provisioning and its manifest identifies Linux guests.
pub fn provisioning(dir: &Path) -> Result<Provisioning> {
    let path = dir.join(LAYER_RECORD);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let manifest = crate::uefi::Bundle::open(dir)?.manifest;
            return Ok(Provisioning {
                linux: manifest.agent == crate::uefi::Agent::VkAgent,
                ..Provisioning::default()
            });
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        Ok(_) => {}
    }
    let layer = read_layer(dir)?;
    Ok(Provisioning {
        provision: layer.provision,
        workdir: layer.workdir,
        linux: layer.linux,
        env: layer.env,
    })
}

/// Apply `stage`'s machine directives (`firmware`, `tpm`) to `layer`.
/// Stages built on this layer inherit them.
fn machine_directives(stage: &Stage, layer: &mut Layer) -> Result<()> {
    let firmware = stage.directive("firmware");
    let tpm = stage.directive("tpm");
    if layer.bios {
        // A BIOS machine has neither UEFI variables nor a TPM.
        if let Some(firmware) = firmware {
            bail!("# vk: firmware={firmware}: the layer boots through a BIOS");
        }
        if tpm == Some("on") {
            bail!("# vk: tpm=on: a layer that boots through a BIOS has no TPM");
        }
    }
    if let Some(firmware) = firmware {
        layer.secure_boot = firmware == "uefi-secboot";
    }
    if let Some(tpm) = tpm {
        layer.tpm = tpm == "on";
    }
    Ok(())
}

/// Read [`LAYER_RECORD`] from bundle `dir` only if it has a `version`, so a stray
/// `layer.json` does not make a Dockerfile a Windows one.
fn layer_record(dir: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join(LAYER_RECORD)).ok()?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .filter(|record| record.get("version").is_some())
}

/// Where a generalize step writes its answer file, as [`SYSPREP`] names it. The next step on the
/// generalized layer deletes it (see [`make_step`]), as it holds the Administrator password; a
/// bundle of the generalized layer itself still has it.
const GENERALIZE_ANSWER: &str = r"C:\vk\generalize.xml";

/// Generalize the image and power off; its next boot runs [`GENERALIZE_XML`].
const SYSPREP: &str = r"C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /quiet /unattend:C:\vk\generalize.xml";

/// [`GENERALIZE_XML`] with the Administrator password `password`.
fn generalize_answer(password: &str) -> String {
    GENERALIZE_XML.replace("@PASSWORD@", &crate::winiso::xml_escape(password))
}

/// Write the answer file `answer` through `ga`, start sysprep and wait for it to power `vm` off.
fn generalize(ga: &mut Client, answer: &str, vm: &mut crate::uefi::Guest) -> Result<()> {
    crate::winexec::put(ga, GENERALIZE_ANSWER, answer.as_bytes())?;
    // Sysprep powers the guest off when it is done; nothing to wait for but that.
    crate::winexec::exec_command_line(ga, SYSPREP, &[], None, true, &mut std::io::sink())?;
    if !vm.wait_poweroff(SYSPREP_TIMEOUT)? {
        bail!(
            "sysprep did not power the guest off within {}s",
            SYSPREP_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

/// The answer file a generalized image's first boot runs: a fresh computer name, no OOBE
/// pages, the image's Administrator password (`@PASSWORD@`).
const GENERALIZE_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>*</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts>
        <AdministratorPassword><Value>@PASSWORD@</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <OOBE><HideEULAPage>true</HideEULAPage><ProtectYourPC>3</ProtectYourPC><SkipMachineOOBE>true</SkipMachineOOBE></OOBE>
    </component>
  </settings>
</unattend>
"#;

/// What a stage's steps boot: its guests' size and the layer cache; whether the step asks
/// Windows how long it keeps working.
#[derive(Clone, Copy)]
struct Steps<'a> {
    cpus: u32,
    mem: &'a str,
    cache: &'a Path,
    /// Where the hosts share layers, if they do.
    registry: Option<&'a crate::config::Registry>,
    /// Whether a step takes a layer the registry holds ([`Options::pull_layers`]).
    pull: bool,
    net: &'a crate::build::BuildNet,
    refs: &'a Refs,
    evaluation: bool,
}

fn run_step(layer: &mut Layer, run: &parser::Run, what: &str, steps: &Steps) -> Result<()> {
    let reboot = reboot_mode(run)?;
    let network = network_mode(run)?;
    let line = command_line(&layer.shell, &run.cmd);
    eprintln!("virtkit: {what} RUN {}", first_line(&line));
    let material = run_material(layer, &line, reboot, network);
    step(layer, &material, steps, network, |ga, l, vm| {
        let code = crate::winexec::exec_command_line(
            ga,
            &line,
            &l.env,
            l.workdir.as_deref(),
            false,
            &mut std::io::stderr().lock(),
        )?;
        let Some(restart) = wants_restart(reboot, code) else {
            bail!("RUN {} exited {code}", first_line(&line));
        };
        if restart {
            eprintln!("virtkit: {what} restarting the guest");
            restart_guest(ga, code, vm)?;
        }
        Ok(())
    })
}

/// A `RUN` step's material: its command line, flags, and the `ENV` and `WORKDIR` it runs with.
fn run_material(layer: &Layer, line: &str, reboot: &str, network: bool) -> String {
    format!(
        "RUN\0{line}\0{reboot}\0{network}\0{:?}\0{:?}",
        layer.env, layer.workdir
    )
}

fn copy_step(
    layer: &mut Layer,
    copy: &parser::Copy,
    what: &str,
    context: &Path,
    steps: &Steps,
) -> Result<()> {
    let (targets, material) = copy_plan(copy, context, layer.workdir.as_deref())?;
    eprintln!(
        "virtkit: {what} COPY {} -> {}",
        copy.sources.join(" "),
        copy.dest
    );
    step(layer, &material, steps, false, |ga, _, _| {
        make_dirs(ga, targets.iter().map(|(t, _)| t.as_str()))?;
        for (target, path) in &targets {
            let file =
                std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
            crate::winexec::write_from(ga, target, file)?;
        }
        Ok(())
    })
}

/// The Windows command line `cmd` is: a shell form after `shell`, as Docker runs it on
/// Windows, or the exec form's arguments quoted.
pub fn command_line(shell: &[String], cmd: &Cmdline) -> String {
    let quoted = |args: &[String]| {
        args.iter()
            .map(|a| crate::winexec::quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ")
    };
    match cmd {
        Cmdline::Shell(text) => format!("{} {text}", quoted(shell)),
        Cmdline::Exec(argv) => quoted(argv),
    }
}

/// The provisioning a `CMD` records: its command line, or none for `CMD []`, which clears it
/// as in Docker.
fn provision(shell: &[String], cmd: &Cmdline) -> Option<String> {
    Some(command_line(shell, cmd)).filter(|line| !line.is_empty())
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

/// `path` made absolute against the stage's `WORKDIR` (or `C:\`): one with a drive or a UNC
/// path stays, one with a leading `\` or `/` is rooted at `C:`.
fn absolute(path: &str, workdir: Option<&str>) -> String {
    let path = path.replace('/', "\\");
    if path.as_bytes().get(1) == Some(&b':') || path.starts_with("\\\\") {
        path
    } else if path.starts_with('\\') {
        format!("C:{path}")
    } else {
        format!("{}\\{path}", workdir.unwrap_or("C:").trim_end_matches('\\'))
    }
}

/// Whether a `COPY` destination names a directory: a trailing separator, or `.` or `..`.
fn names_dir(dest: &str) -> bool {
    dest.ends_with('\\') || matches!(dest.rsplit('\\').next(), Some("." | ".."))
}

/// What a `COPY` writes: each source file's guest path and host path, and the step's material,
/// which names every target and digest, as the files are hashed a piece at a time.
fn copy_plan(
    copy: &parser::Copy,
    context: &Path,
    workdir: Option<&str>,
) -> Result<(Vec<(String, PathBuf)>, String)> {
    let (files, has_dir) = copy_sources(context, &copy.sources)?;
    let dest = copy.dest.replace('/', "\\");
    let into_dir = names_dir(&dest) || files.len() > 1 || has_dir;
    let base = absolute(&dest, workdir);
    let mut material = format!("COPY\0{base}\0{into_dir}");
    let mut targets = Vec::new();
    for (rel, path) in files {
        let target = copy_target(&base, &rel, into_dir);
        let digest = crate::winiso::sha256_file(&path)?;
        material.push_str(&format!("\0{target}\0{digest}"));
        targets.push((target, path));
    }
    Ok((targets, material))
}

/// Where the file `rel` of a `COPY` to the absolute `base` lands, `.` and `..` resolved.
fn copy_target(base: &str, rel: &str, into_dir: bool) -> String {
    let path = if into_dir {
        format!("{base}\\{}", rel.replace('/', "\\"))
    } else {
        base.to_string()
    };
    // The root, `C:` or `\\server\share`, stays; `..` goes no higher.
    let parts: Vec<&str> = path.split('\\').collect();
    let root_len = if path.starts_with("\\\\") { 4 } else { 1 };
    let (root, rest) = parts.split_at(root_len.min(parts.len()));
    let mut out: Vec<&str> = Vec::new();
    for part in rest {
        match *part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    format!("{}\\{}", root.join("\\"), out.join("\\"))
}

/// The files `sources` (context-relative, files or directories) name: (relative name, path),
/// sorted, and whether a source is a directory. Nothing outside `context` is read: a source
/// or a symlink leading out of it is refused, as is a symlink to a directory.
fn copy_sources(context: &Path, sources: &[String]) -> Result<(Vec<(String, PathBuf)>, bool)> {
    let context = context
        .canonicalize()
        .with_context(|| format!("build context {}", context.display()))?;
    let mut files = Vec::new();
    let mut has_dir = false;
    for source in sources {
        let relative = Path::new(source);
        if relative.is_absolute() || relative.components().any(|c| c == Component::ParentDir) {
            bail!("COPY {source}: a source is a path inside the build context");
        }
        let path = context.join(relative);
        if std::fs::symlink_metadata(&path).is_err() {
            bail!("COPY {source}: not found in the build context");
        }
        let real = inside(&context, &path).with_context(|| format!("COPY {source}"))?;
        if real.is_dir() {
            has_dir = true;
            walk(&context, &real, &mut files).with_context(|| format!("COPY {source}"))?;
        } else {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("COPY {source}: not a UTF-8 file name"))?;
            files.push((name.to_string(), real));
        }
    }
    files.sort();
    Ok((files, has_dir))
}

/// `path` past any symlink, refused unless it stays inside `context` (canonical).
fn inside(context: &Path, path: &Path) -> Result<PathBuf> {
    let real = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;
    if !real.starts_with(context) {
        bail!("{} leads outside the build context", path.display());
    }
    Ok(real)
}

/// Add the files under the directory `root` to `files`, named relative to it. A symlink to a
/// file is followed if it stays inside `context`; one to a directory is refused, so the walk
/// cannot loop.
fn walk(context: &Path, root: &Path, files: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).with_context(|| format!("{}", dir.display()))? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(root)?
                .to_str()
                .with_context(|| format!("{}: not a UTF-8 file name", path.display()))?
                .to_string();
            if kind.is_file() {
                files.push((rel, path));
            } else if kind.is_symlink() {
                let real = inside(context, &path)?;
                if real.is_dir() {
                    bail!("{rel}: a symlink to a directory, which such a build does not follow");
                }
                files.push((rel, real));
            } else {
                bail!("{rel}: not a regular file");
            }
        }
    }
    Ok(())
}

/// `s` as a PowerShell single-quoted string; PowerShell takes the typographic single quotes
/// for quotes too.
fn ps_quote(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// A PowerShell line creating the directory `dir`, as `mkdir -p` would.
fn mkdir_line(dir: &str) -> String {
    format!(
        "New-Item -ItemType Directory -Force -Path {} | Out-Null",
        ps_quote(dir)
    )
}

/// Create the directories `files` go into, in one command.
fn make_dirs<'a>(ga: &mut Client, files: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut dirs: Vec<&str> = files
        .filter_map(|f| f.rsplit_once('\\').map(|(d, _)| d))
        .collect();
    dirs.sort();
    dirs.dedup();
    if dirs.is_empty() {
        return Ok(());
    }
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for dir in &dirs {
        script.push_str(&mkdir_line(dir));
        script.push('\n');
    }
    match crate::winexec::powershell(ga, &script, "COPY")? {
        0 => Ok(()),
        code => bail!("creating {} in the guest failed ({code})", dirs.join(", ")),
    }
}

/// Restart the guest in place, after a step that exited `code`, and wait for its agent.
fn restart_guest(ga: &mut Client, code: i32, guest: &mut crate::uefi::Guest) -> Result<()> {
    crate::winexec::restart(ga, code, &mut || guest.running())?;
    let socket = guest.agent_socket();
    *ga = Client::connect_while(&socket, AGENT_TIMEOUT, "build step", &mut || {
        guest.running()
    })
    .context("qemu-ga did not come back after the restart")?;
    Ok(())
}

/// The cache key of the step `material` on `layer`: its parent, the instruction, and what
/// `ENV` and `WORKDIR` left for the step to make.
fn step_key(layer: &Layer, material: &str) -> String {
    let workdir = layer.workdir.as_deref().filter(|_| layer.unmade_workdir);
    // Include Secure Boot in the key because a step's drivers may not load under it.
    // Keys without Secure Boot retain the existing cache format. The TPM is not in it: steps
    // run without one.
    let firmware = if layer.secure_boot {
        "\0uefi-secboot"
    } else {
        ""
    };
    hex(&Sha256::digest(
        format!(
            "winbuild-step-v1\0{}\0{material}\0{:?}\0{workdir:?}{firmware}",
            layer.key, layer.unsaved_env
        )
        .as_bytes(),
    ))
}

/// Make the layer `material` names on top of `layer`, or take it from the cache: boot the guest
/// on an overlay, with a `network` or none, make the variables `ENV` set and the directory
/// `WORKDIR` named since the last step, apply `act`, and power off.
fn step(
    layer: &mut Layer,
    material: &str,
    steps: &Steps,
    network: bool,
    act: impl FnOnce(&mut Client, &Layer, &mut crate::uefi::Guest) -> Result<()>,
) -> Result<()> {
    cached_step(layer, material, steps, |layer, work, disk| {
        make_step(layer, work, disk, steps, network, act)
    })
}

/// Look up `material` on top of `layer`. On a miss, `make` boots an overlay on the parent disk
/// in the supplied run directory, applies the change and shuts down. It returns the Windows
/// licensing result when requested.
fn cached_step(
    layer: &mut Layer,
    material: &str,
    steps: &Steps,
    make: impl FnOnce(&Layer, &Path, &Path) -> Result<Option<crate::wineval::Evaluation>>,
) -> Result<()> {
    let key = step_key(layer, material);
    let dir = steps.cache.join("layers").join(&key);
    // Referenced before it is looked at, so a sweep cannot take it between the two.
    steps.refs.reference(&dir)?;
    let mut cached = crate::wincache::has(&dir, "complete")?;
    // In the registry only: pulled when a step builds on it or a bundle boots it.
    let mut remote = None;
    // Held while this host makes the layer, so the others wait for its push.
    let mut _lock = None;
    if !cached && let Some(rg) = steps.registry {
        let first = if steps.pull {
            remote_step(rg, &key)
        } else {
            Lookup::Missing
        };
        let failed = matches!(first, Lookup::Failed);
        if let Lookup::Found(found) = first {
            remote = Some(found);
        } else {
            _lock = crate::wincache::lock(rg, &key, "layer");
            cached = crate::wincache::has(&dir, "complete")?;
            // Check for a push during the lock wait, unless the first lookup failed.
            if !cached
                && steps.pull
                && !failed
                && let Lookup::Found(found) = remote_step(rg, &key)
            {
                remote = Some(found);
            }
        }
    }
    if cached {
        eprintln!("virtkit:   CACHED {}", &key[..12]);
    } else if remote.is_some() {
        eprintln!("virtkit:   CACHED {} (build cache)", &key[..12]);
    } else {
        ensure(layer, steps.cache, steps.registry, steps.refs)?;
        clear_attempts(&steps.cache.join("layers"), &key);
        let scratch = steps.refs.scratch(&dir)?;
        let work = scratch.make_dir("run")?;
        let disk = scratch.path().join(crate::wincache::BUILT_DISK);
        crate::qcow2::create_new_overlay(&disk, &layer.disk)?;
        let started = Instant::now();
        let evaluation = match make(layer, &work, &disk) {
            Ok(evaluation) => evaluation,
            Err(e) => {
                // The step's logs stay for whoever reads the error; its disk is no use to them.
                let _ = scratch.dir().at(crate::wincache::BUILT_DISK).unlink();
                return Err(e.context(format!("the step's logs are in {}", work.display())));
            }
        };
        if let Some(evaluation) = evaluation {
            let evaluation = serde_json::to_string(&evaluation)?;
            crate::wincache::write_new(scratch.dir(), EVALUATION, 0o666, evaluation.as_bytes())?;
        }
        // Best effort: what is left of it is only in the way.
        let _ = scratch.remove_dir("run");
        crate::wincache::write_password(scratch.dir(), &layer.password)?;
        crate::wincache::write_new(scratch.dir(), "complete", 0o666, b"")?;
        scratch.publish()?;
        eprintln!("virtkit:   done in {}s", started.elapsed().as_secs());
        // A disk built on this host, not pulled, is pushed. A concurrent build here that
        // placed its own first may push the same layer too, which is harmless.
        if let Some(rg) = steps.registry
            && crate::wincache::has(&dir, crate::wincache::BUILT_DISK)?
        {
            push_step(rg, &key, &dir, layer, &steps.refs.chunk_dirs());
        }
    }
    // A layer records the password its install was given, which need not be the one of the
    // layer this host has under it: either may have come from another host.
    let mut evaluated = crate::wincache::has(&dir, EVALUATION)?;
    if let Some(remote) = remote {
        layer.disk = dir.join(crate::wincache::PULLED_DISK);
        layer.pending = Some(Pending {
            digest: remote.digest,
            base: false,
        });
        layer.password = remote.password;
        evaluated |= !remote.meta["evaluation"].is_null();
    } else {
        layer.disk = crate::wincache::layer_disk(&dir)?;
        // A cached layer's disk may stand on entries this build has not referenced yet.
        steps.refs.reference_chain(steps.cache, &layer.disk)?;
        layer.pending = None;
        if let Some(password) = crate::wincache::password(&dir)? {
            layer.password = password;
        }
    }
    layer.key = key;
    layer.unsaved_env.clear();
    layer.unmade_workdir = false;
    layer.generalized = false;
    // Made by a build that did not ask Windows, or could not. Its pull is no best effort: a
    // layer that cannot be pulled fails the build as a [`PullFailed`].
    if !layer.linux && (cached || layer.pending.is_some()) && steps.evaluation && !evaluated {
        ensure(layer, steps.cache, steps.registry, steps.refs)?;
        if let Err(e) = evaluate_cached(layer, &dir, steps) {
            crate::wineval::warn_unread(&e);
        }
    }
    Ok(())
}

/// Boot the cached `layer` without a network to query Windows' licensing and record the answer
/// in its directory `dir`. Later builds reuse it: the answer is a date.
fn evaluate_cached(layer: &Layer, dir: &Path, steps: &Steps) -> Result<()> {
    let entry = crate::wincache::open_entry(dir)?
        .with_context(|| format!("{} is gone from the Windows build cache", dir.display()))?;
    let scratch = steps.refs.scratch(dir)?;
    let work = scratch.make_dir("run")?;
    let disk = scratch.path().join(crate::wincache::BUILT_DISK);
    crate::qcow2::create_new_overlay(&disk, &layer.disk)?;
    let evaluation = make_step(layer, &work, &disk, steps, false, |_, _, _| Ok(()));
    // Best effort: the next attempt at this key clears a leftover (see [`clear_attempts`]).
    scratch.remove();
    if let Some(evaluation) = evaluation? {
        let evaluation = serde_json::to_string(&evaluation)?;
        crate::wincache::replace(&entry, EVALUATION, evaluation.as_bytes())?;
    }
    Ok(())
}

/// Remove what earlier attempts at the layer `key` left in `layers`: a failed step keeps its
/// logs (see [`step`]), and a killed build its whole directory. An attempt under way is left
/// alone; the new attempt replaces the logs of the others, however recent.
fn clear_attempts(layers: &Path, key: &str) {
    crate::wincache::clear_dead_scratch(
        layers,
        Some(key),
        std::time::Duration::ZERO,
        std::time::SystemTime::now(),
    );
}

/// A layer the build cache holds, to be pulled when something needs its disk.
struct Remote {
    /// The manifest the layer was looked up as.
    digest: String,
    /// What it was pushed with.
    meta: serde_json::Value,
    /// The password of its install, which its `meta` must record.
    password: String,
}

/// Layer `key` as the build cache `rg` holds it. `Missing` when the registry does not have it,
/// or has it without the password a layer must record, which a build then makes again.
fn remote_step(rg: &crate::config::Registry, key: &str) -> Lookup<Remote> {
    let (digest, meta) = match crate::wincache::remote(rg, key) {
        Ok(Some(found)) => found,
        Ok(None) => return Lookup::Missing,
        Err(e) => {
            eprintln!(
                "virtkit: warning: looking up layer {} in the build cache failed: {e:#}",
                &key[..12]
            );
            return Lookup::Failed;
        }
    };
    let Some(password) = meta["password"].as_str().map(str::to_string) else {
        eprintln!(
            "virtkit: warning: the build cache's layer {} has no password; building it again",
            &key[..12]
        );
        return Lookup::Missing;
    };
    Lookup::Found(Remote {
        digest,
        meta,
        password,
    })
}

/// Pull layer `key`, the manifest `digest` in `rg`, into its directory under `cache`; false
/// when the registry does not have it. What boots over it with `refs` reads the chunks pulled.
fn pull_step(
    rg: &crate::config::Registry,
    cache: &Path,
    key: &str,
    digest: &str,
    refs: &Refs,
) -> Result<bool> {
    let chunks = crate::wincache::hold_chunks(cache)?;
    let tmp = chunks.scratch(crate::wincache::LAYERS, key)?;
    let pulled = (|| -> Result<bool> {
        let Some((meta, from)) = crate::wincache::pull(rg, &chunks, key, Some(digest), &tmp)?
        else {
            return Ok(false);
        };
        // Without the password of its install the layer cannot be logged into.
        if !meta["password"].is_string() {
            eprintln!(
                "virtkit: warning: the build cache's layer {} has no password",
                &key[..12]
            );
            return Ok(false);
        }
        if !meta["evaluation"].is_null() {
            let evaluation = meta["evaluation"].to_string();
            crate::wincache::write_new(tmp.dir(), EVALUATION, 0o666, evaluation.as_bytes())?;
        }
        crate::wincache::write_new(tmp.dir(), "complete", 0o666, b"")?;
        chunks.publish(&tmp, from, refs)?;
        Ok(true)
    })();
    if !matches!(pulled, Ok(true)) {
        tmp.remove();
    }
    Ok(pulled.unwrap_or_else(|e| {
        eprintln!(
            "virtkit: warning: pulling layer {} failed: {e:#}",
            &key[..12]
        );
        false
    }))
}

/// Push the layer `key` this host just made in `dir` over `parent`, the layer it was made on.
/// Best effort, as the Linux build cache's pushes: the layer is built here either way.
/// `dirs` as for [`crate::wincache::push`].
fn push_step(
    rg: &crate::config::Registry,
    key: &str,
    dir: &Path,
    parent: &Layer,
    dirs: &ChunkDirs,
) {
    // A layer Windows did not answer for has no evaluation; one that does not parse is pushed
    // without it too, and the host that pulls it asks Windows again (`evaluate_cached`).
    let evaluation = crate::wincache::read(dir, EVALUATION)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let meta = serde_json::json!({
        "password": parent.password,
        "evaluation": evaluation,
    });
    if let Err(e) = crate::wincache::push(
        rg,
        key,
        &dir.join(crate::wincache::BUILT_DISK),
        dirs,
        parent.disk.parent(),
        meta,
    ) {
        eprintln!(
            "virtkit: warning: pushing layer {} failed: {e:#}",
            &key[..12]
        );
    }
}

/// Start the step's switch in `work` and return the guest NICs.
/// Skip both when `network` is false.
fn spawn_step_switch(
    work: &Path,
    steps: &Steps,
    network: bool,
) -> Result<(SwitchGuard, Vec<crate::vmm::Nic>)> {
    if !network {
        return Ok((SwitchGuard(None), Vec::new()));
    }
    let vsock = work.join("vsock.sock");
    let (allow_ip, allow_name, restrict) = steps.net.switch_policy();
    let spawn = crate::run::spawn_vm_switch(
        &vsock,
        work,
        crate::run::NET_VSOCK_PORT,
        allow_ip,
        allow_name,
        &[],
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        None,
        None,
        restrict,
        steps.net.cap(),
        None,
        None,
        crate::prio::Prio::Normal,
    );
    let (child, attach) = match tokio::runtime::Handle::try_current() {
        Ok(rt) => rt.block_on(spawn),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("starting a runtime to spawn the step's switch")?
            .block_on(spawn),
    }?;
    Ok((SwitchGuard(Some(child)), attach.nics))
}

/// [`step`]'s guest: boot `disk` with `work` as its run directory and, given `network`, on a
/// switch of its own as `vk run --net` has; make the variables `ENV` set and the directory
/// `WORKDIR` named since the last step, apply `act`, and power off. Returns what Windows said
/// of its licensing when `steps` asks for it.
fn make_step(
    layer: &Layer,
    work: &Path,
    disk: &Path,
    steps: &Steps,
    network: bool,
    act: impl FnOnce(&mut Client, &Layer, &mut crate::uefi::Guest) -> Result<()>,
) -> Result<Option<crate::wineval::Evaluation>> {
    if layer.nt5 {
        bail!(
            "a Windows Server 2003 layer takes no build step (RUN, COPY, ENV, WORKDIR): vk \
             waits for Windows through PowerShell, which Server 2003 lacks"
        );
    }
    // Declared before the guest, so it outlives it.
    let (_switch, nics) = spawn_step_switch(work, steps, network)?;
    if layer.secure_boot {
        crate::uefi::seed_secure_boot(work)?;
    }
    let mut vm = crate::uefi::Guest::boot(
        work,
        "vk-build",
        vec![Disk::overlay(disk.to_path_buf())],
        steps.cpus,
        steps.mem,
        nics,
        steps.refs.chunk_dirs(),
        layer.bios.then(|| crate::uefi::BiosMedia {
            nt5: layer.nt5,
            ..Default::default()
        }),
    )?;
    let mut ga = setup_complete(&mut vm)?;
    if layer.generalized {
        // Best effort: the answer file only matters for the password it holds.
        let _ = crate::winexec::cmd(&mut ga, &["del", "/f", "/q", GENERALIZE_ANSWER]);
    }
    let workdir = layer.workdir.as_deref().filter(|_| layer.unmade_workdir);
    if let Some(script) = prepare_script(&layer.unsaved_env, workdir) {
        match crate::winexec::powershell(&mut ga, &script, "ENV/WORKDIR")? {
            0 => {}
            code => bail!("saving ENV and WORKDIR failed ({code})"),
        }
    }
    act(&mut ga, layer, &mut vm)?;
    let evaluation = if steps.evaluation {
        eprintln!("virtkit:   reading Windows' licensing");
        crate::wineval::query(&mut ga)
    } else {
        None
    };
    drop(ga);
    vm.shutdown()?;
    Ok(evaluation)
}

/// [`crate::uefi::wait_started`] for a step's guest `vm`, within [`AGENT_TIMEOUT`].
fn setup_complete(vm: &mut crate::uefi::Guest) -> Result<Client> {
    let (socket, console) = (vm.agent_socket(), vm.console());
    crate::uefi::wait_started(&socket, &console, AGENT_TIMEOUT, "build step", &mut || {
        vm.running()
    })
}

/// A step's switch, stopped however the step ends.
struct SwitchGuard(Option<std::process::Child>);

impl Drop for SwitchGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            crate::run::stop_switch(child);
        }
    }
}

/// The PowerShell making `vars` machine-wide environment variables, as Docker persists `ENV` in
/// the image, and creating `workdir`, as Docker does a `WORKDIR`; `None` when there is neither.
fn prepare_script(vars: &[(String, String)], workdir: Option<&str>) -> Option<String> {
    if vars.is_empty() && workdir.is_none() {
        return None;
    }
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for (k, v) in vars {
        script.push_str(&format!(
            "[Environment]::SetEnvironmentVariable({}, {}, 'Machine')\n",
            ps_quote(k),
            ps_quote(v)
        ));
    }
    if let Some(dir) = workdir {
        script.push_str(&mkdir_line(dir));
        script.push('\n');
    }
    Some(script)
}

/// Build `vm.json` for `layer`. Omit `"nt5"` when false so older vk releases that
/// reject unknown fields can still read other bundles.
fn bundle_manifest(layer: &Layer, cpus: u32, mem: &str) -> serde_json::Value {
    let mut manifest = serde_json::json!({
        "firmware": if layer.bios { "bios" } else { "uefi" },
        "cpus": cpus,
        "mem": mem,
        "disks": ["disk.qcow2"],
        "secure_boot": layer.secure_boot,
        "tpm": layer.tpm,
    });
    if layer.nt5 {
        manifest["nt5"] = true.into();
    }
    if layer.linux {
        manifest["agent"] = serde_json::json!(crate::uefi::Agent::VkAgent);
    }
    manifest
}

/// Write the bundle `vk run` boots into `out`: `vm.json` (`cpus` and `mem`), an overlay over
/// the built layer, the Administrator password (Windows) and, last, its record ([`LAYER_RECORD`]), with
/// the layer's `evaluation`.
pub(crate) fn write_bundle(
    layer: &Layer,
    cpus: u32,
    mem: &str,
    evaluation: crate::wineval::Evaluation,
    out: &Path,
) -> Result<()> {
    std::fs::create_dir_all(out)?;
    // Gone until the rest is written, so a bundle half rewritten names no layer.
    let record = out.join(LAYER_RECORD);
    let _ = std::fs::remove_file(&record);
    let disk = out.join("disk.qcow2");
    let _ = std::fs::remove_file(&disk);
    crate::qcow2::create_overlay(&disk, &layer.disk)?;
    std::fs::write(
        out.join(crate::uefi::MANIFEST),
        serde_json::to_string_pretty(&bundle_manifest(layer, cpus, mem))?,
    )?;
    let password = out.join("admin-password");
    let _ = std::fs::remove_file(&password);
    if !layer.linux {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&password)?;
        writeln!(file, "{}", layer.password)?;
    }
    let mut value = serde_json::to_value(layer)?;
    value["version"] = LAYER_RECORD_VERSION.into();
    if let serde_json::Value::Object(fields) = serde_json::to_value(evaluation)? {
        value
            .as_object_mut()
            .context("a layer record")?
            .extend(fields);
    }
    let tmp = out.join(format!("{LAYER_RECORD}.tmp"));
    std::fs::write(&tmp, serde_json::to_string_pretty(&value)?)?;
    std::fs::rename(&tmp, &record)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    pub fn layer() -> Layer {
        Layer {
            disk: PathBuf::from("/c/disk.qcow2"),
            key: "parent".into(),
            password: "p".into(),
            shell: DEFAULT_SHELL.iter().map(|s| s.to_string()).collect(),
            env: Vec::new(),
            workdir: None,
            provision: None,
            secure_boot: false,
            tpm: false,
            bios: false,
            nt5: false,
            linux: false,
            unsaved_env: Vec::new(),
            unmade_workdir: false,
            generalized: false,
            pending: None,
        }
    }

    /// A bundle whose layer is `layer`, its disk over a raw one holding `bytes`.
    pub fn layer_bundle(dir: &Path, layer: Layer, bytes: &[u8]) -> PathBuf {
        let raw = dir.join("base.raw");
        std::fs::write(&raw, bytes).unwrap();
        let (layer, out) = (Layer { disk: raw, ..layer }, dir.join("source"));
        write_bundle(&layer, 2, "4G", Default::default(), &out).unwrap();
        out
    }

    pub fn linux_layer() -> Layer {
        Layer {
            key: "d".repeat(64),
            linux: true,
            bios: true,
            env: vec![("SITE".into(), "lab".into())],
            provision: Some("/setup.sh".into()),
            ..layer()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn parsed(text: &str) -> Vec<Stage> {
        stages(parser::parse(text).unwrap()).unwrap()
    }

    /// A stage's guests take its `# vk:` size, else the build's, held under a ceiling when the
    /// build has one.
    #[test]
    fn a_ceiling_holds_the_guest_size_a_dockerfile_asks() {
        let opts = |ceiling| Options {
            dockerfile: PathBuf::new(),
            context: PathBuf::new(),
            target: None,
            out: PathBuf::new(),
            cpus: 2,
            mem: "2G".into(),
            net: crate::build::BuildNet::All,
            reinstall: false,
            registry: None,
            media_registry: Err(crate::winiso::NO_REGISTRY.to_string()),
            approved_media: None,
            pipeline: None,
            scope: None,
            chunk_dirs: ChunkDirs::default(),
            pull_layers: true,
            ceiling,
        };
        let big = &parsed("# vk: cpus=8 mem=16G\nFROM base\n")[0];
        let plain = &parsed("FROM base\n")[0];
        assert_eq!(
            guest_size(big, &opts(None), false).unwrap(),
            (8, "16G".into())
        );
        assert_eq!(
            guest_size(big, &opts(Some((4, 4096))), false).unwrap(),
            (4, "4096M".into())
        );
        assert_eq!(
            guest_size(plain, &opts(Some((4, 4096))), false).unwrap(),
            (2, "2G".into())
        );
        // A ceiling below what Windows needs is refused, not clamped to.
        let err = format!(
            "{:#}",
            guest_size(big, &opts(Some((4, 1024))), false).unwrap_err()
        );
        assert!(err.contains("Windows needs"), "{err}");
        let small = &parsed("# vk: mem=1G\nFROM base\n")[0];
        let err = format!(
            "{:#}",
            guest_size(small, &opts(Some((4, 4096))), false).unwrap_err()
        );
        assert!(err.contains("Windows needs"), "{err}");
        // The Windows minimum does not apply to Linux.
        assert_eq!(
            guest_size(small, &opts(Some((4, 1024))), true).unwrap(),
            (2, "1G".into())
        );
        // An invalid size is refused with or without a ceiling.
        let mut bad = opts(None);
        bad.mem = "lots".into();
        assert!(guest_size(plain, &bad, false).is_err());
    }

    #[test]
    fn an_unquoted_escape_with_nothing_to_escape_needs_an_escape_directive() {
        // (instruction, the instruction and word its error names)
        let refused = [
            (r"WORKDIR C:\tools", r"WORKDIR C:\tools:"),
            (r"WORKDIR C:\7zip", r"WORKDIR C:\7zip:"),
            (r"WORKDIR C:/a\b", r"WORKDIR C:/a\b:"),
            (r#"WORKDIR "C:\a"\b"#, r#"WORKDIR "C:\a"\b:"#),
            (r"WORKDIR \\srv\share", r"WORKDIR \\srv\share:"),
            (r"COPY C:\a C:/", r"COPY C:\a:"),
            (r"COPY a b C:\tools", r"COPY C:\tools:"),
            (r"COPY [a C:\b]", r"COPY C:\b]:"),
            (r"ENV A=1 P=C:\tools", r"ENV P C:\tools:"),
            (r"ENV P C:\tools;D:\x", r"ENV P C:\tools;D:\x:"),
            (r"ENV K\ey=v", r"ENV K\ey:"),
            (r"WORKDIR C:\_work", r"WORKDIR C:\_work:"),
            (r"WORKDIR C:\été", r"WORKDIR C:\été:"),
            (r"COPY .ssh C:\.ssh", r"COPY C:\.ssh:"),
            (r"ENV P=C:\(x)", r"ENV P C:\(x):"),
            // A lone `\` at the end of a line continues it; after `\\` it ends the word.
            (r"WORKDIR C:/dir\\\", r"WORKDIR C:/dir\\\:"),
            (r"COPY a C:/dir\\\", r"COPY C:/dir\\\:"),
            (r"ENV P=C:/dir\\\", r"ENV P C:/dir\\\:"),
            // JSON strings are decoded first.
            (r#"COPY ["a", "C:\\b"]"#, r"COPY C:\b:"),
            (r#"COPY ["a\\_b", "C:/"]"#, r"COPY a\_b:"),
            (r#"COPY ["a", "C:/dir\\"]"#, r"COPY C:/dir\:"),
        ];
        for (line, want) in refused {
            let text = format!("FROM base\n{line}\n");
            let err = refusal(&text);
            assert!(err.contains(want), "{line}: {err}");
            assert!(err.contains("\"# escape=`\""), "{line}: {err}");
            for escape in ['`', '\\'] {
                parsed(&format!("# escape={escape}\n{text}"));
            }
        }
        let env = |value: &str| Instruction::Env(vec![("P".into(), value.into())]);
        let workdir = |dir: &str| Instruction::Workdir(dir.into());
        let copy = |source: &str, dest: &str, json| {
            Instruction::Copy(parser::Copy {
                sources: vec![source.into()],
                dest: dest.into(),
                json,
                from: None,
                chown: None,
                chmod: None,
                link: false,
                add: None,
                extra_flags: Vec::new(),
            })
        };
        let taken = [
            (r"WORKDIR C:/tools", workdir("C:/tools")),
            (r#"WORKDIR "C:\tools""#, workdir(r"C:\tools")),
            (r"WORKDIR 'C:\tools'", workdir(r"C:\tools")),
            (r"WORKDIR C:\\tools", workdir(r"C:\tools")),
            (r"WORKDIR C:/a\ b", workdir("C:/a b")),
            (r#"ENV P="a \"b\"""#, env(r#"a "b""#)),
            (r#"ENV P="C:\a b""#, env(r"C:\a b")),
            (r"ENV P=a\$b", env("a$b")),
            (r#"ENV P=\"a\'b"#, env(r#""a'b"#)),
            (r#"COPY "a\b" 'C:\c d'"#, copy(r"a\b", r"C:\c d", false)),
            (
                r#"COPY ["a\\ b", "C:\\\\b\\\\"]"#,
                copy("a b", r"C:\b\", true),
            ),
            (r#"COPY ["a", "'C:\\b'"]"#, copy("a", r"C:\b", true)),
        ];
        for (line, want) in taken {
            let stages = parsed(&format!("FROM base\n{line}\n"));
            assert_eq!(stages[0].body, [want], "{line}");
        }
        for line in [r"RUN C:\setup.exe", r"CMD C:\run.exe", r"LABEL a=C:\b"] {
            parsed(&format!("FROM base\n{line}\n"));
        }
    }

    /// The error checking the one stage of `text` gives.
    fn refusal(text: &str) -> String {
        let err = stages(parser::parse(text).unwrap())
            .and_then(|stages| check_stage(&stages[0], Path::new("/ctx"), false))
            .unwrap_err();
        format!("{err:#}")
    }

    const WINISO: &str = "FROM winiso:ws.iso@sha256:7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51 \
         --drivers=v.iso@sha256:7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51 AS base\n";

    #[test]
    fn sysprep_reads_the_answer_file_a_generalize_step_writes() {
        assert!(SYSPREP.ends_with(&format!("/unattend:{GENERALIZE_ANSWER}")));
    }

    #[test]
    fn a_dockerfile_builds_a_bundle_when_a_stage_installs_or_targets_windows() {
        let ctx = scratch("is-windows");
        let windows = |text: &str| builds_bundle(text, &ctx);
        assert!(
            windows("FROM winiso:ws.iso@sha256:aa --drivers=v.iso@sha256:bb AS base\nRUN x\n")
                .unwrap()
        );
        assert!(windows("FROM --platform=windows/amd64 base\n").unwrap());
        assert!(windows("FROM iso:a.iso@sha256:aa\n").unwrap());
        assert!(!installs_windows("FROM iso:a.iso@sha256:aa\n").unwrap());
        assert!(!windows("FROM alpine:3.20\nRUN apk add curl\n").unwrap());
        assert!(windows("FROM\n").is_err());
        std::fs::create_dir_all(ctx.join("base-out")).unwrap();
        assert!(!windows("FROM base-out\n").unwrap());
        // A stray layer.json, without the record's version, leaves the build a Linux one.
        std::fs::write(ctx.join("base-out").join(LAYER_RECORD), "{}").unwrap();
        assert!(!windows("FROM base-out\n").unwrap());
        std::fs::write(ctx.join("base-out").join(LAYER_RECORD), r#"{"version":1}"#).unwrap();
        assert!(windows("FROM base-out\n").unwrap());
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn the_target_is_named_numbered_or_the_last_stage() {
        let stages = parsed("FROM a AS one\nFROM b\nFROM c AS three\n");
        assert_eq!(target_index(&stages, None).unwrap(), 2);
        assert_eq!(target_index(&stages, Some("one")).unwrap(), 0);
        assert_eq!(target_index(&stages, Some("1")).unwrap(), 1);
        assert!(target_index(&stages, Some("3")).is_err());
        assert!(target_index(&stages, Some("two")).is_err());
        assert!(target_index(&[], None).is_err());
        let err = super::stages(parser::parse("ARG V=1\nFROM a\n").unwrap())
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("ARG before the first FROM"),
            "{err}"
        );
    }

    #[test]
    fn run_takes_reboot_and_network_only() {
        let reboot = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Run(run) = &stages[0].body[0] else {
                unreachable!()
            };
            reboot_mode(run).map(str::to_string)
        };
        assert_eq!(reboot("RUN a").unwrap(), "auto");
        assert_eq!(reboot("RUN --reboot=never a").unwrap(), "never");
        assert!(reboot("RUN --reboot=sometimes a").is_err());
        assert!(reboot("RUN --reboot=never --reboot=always a").is_err());
        assert!(reboot("RUN --timeout=5m a").is_err());
        assert!(reboot("RUN --mount=type=cache,target=/c a").is_err());
        assert!(reboot("RUN --security=insecure a").is_err());
        let network = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Run(run) = &stages[0].body[0] else {
                unreachable!()
            };
            network_mode(run)
        };
        assert!(!network("RUN a").unwrap());
        assert!(!network("RUN --network=none a").unwrap());
        assert!(network("RUN --network=default --reboot=never a").unwrap());
        assert!(network("RUN --network=host a").is_err());
    }

    #[test]
    fn a_run_restarts_on_its_exit_code_as_reboot_says() {
        assert_eq!(wants_restart("auto", 0), Some(false));
        assert_eq!(wants_restart("auto", 3010), Some(true));
        assert_eq!(wants_restart("auto", 1641), Some(true));
        assert_eq!(wants_restart("always", 0), Some(true));
        assert_eq!(wants_restart("never", 0), Some(false));
        assert_eq!(wants_restart("never", 3010), None);
        assert_eq!(wants_restart("always", 3010), None);
        assert_eq!(wants_restart("auto", 1), None);
    }

    #[test]
    fn what_a_windows_build_does_not_do_is_refused_before_it_boots() {
        let refused = [
            ("USER admin\n", "runs every step as SYSTEM"),
            ("ARG V\n", "takes no build arguments"),
            ("ADD a.zip C:/\n", "ADD is not supported"),
            ("ADD a.zip C:\\tools\n", "ADD is not supported"),
            ("COPY --from=other a C:/\n", "COPY --from"),
            ("COPY --chown=a a C:/\n", "--chown"),
            ("COPY ${SRC} C:/\n", "variable substitution"),
            ("ENV P=$PATH\n", "variable substitution"),
            ("WORKDIR $HOME\n", "variable substitution"),
            ("ENV ${K}=v\n", "variable substitution"),
            ("SHELL []\n", "non-empty JSON array"),
            ("RUN --network=host a\n", "--network=host"),
            ("ENTRYPOINT [\"a\"]\n", "provisions with CMD alone"),
            (
                "RUN <<EOF\necho a\nEOF\n",
                "heredocs are not supported in a Windows build",
            ),
        ];
        for (body, want) in refused {
            let err = refusal(&format!("{WINISO}{body}"));
            assert!(err.contains(want), "{body}: {err}");
        }
        // Single quotes keep `$` literal.
        let quoted = parsed(&format!(
            "# escape=`\n{WINISO}ENV P=\"C:\\a b\" Q='$X'\nWORKDIR \"C:/x y\"\n"
        ));
        assert_eq!(
            quoted[0].body,
            [
                Instruction::Env(vec![
                    ("P".into(), r"C:\a b".into()),
                    ("Q".into(), "$X".into())
                ]),
                Instruction::Workdir("C:/x y".into())
            ]
        );
        let directives = [
            ("hyperv=on", "`# vk: hyperv` is not supported yet"),
            ("tpm=yes", "expected on or off"),
            ("generalize=yes", "expected on or off"),
            ("activate=on", "expected online or off"),
            (
                "activate=online generalize=on",
                "does not apply to a stage that says generalize=on",
            ),
            ("firmware=bios", "expected uefi or uefi-secboot"),
            ("disk=10G", "at least 20G"),
            ("disk=lots", "at least 20G"),
        ];
        for (line, want) in directives {
            let err = refusal(&format!("# vk: {line}\n{WINISO}"));
            assert!(err.contains(want), "{line}: {err}");
        }
        let err = refusal("# vk: disk=60G\nFROM base\n");
        assert!(err.contains("a winiso: stage's install only"), "{err}");
        let sized = parsed(&format!("# vk: disk=60G generalize=on\n{WINISO}"));
        check_stage(&sized[0], Path::new("/ctx"), false).unwrap();
        for firmware in ["uefi", "uefi-secboot"] {
            let stage = parsed(&format!("# vk: firmware={firmware}\n{WINISO}"));
            check_stage(&stage[0], Path::new("/ctx"), false).unwrap();
        }
        // A TPM is the image's machines', kept by the stages built on it until one says off.
        let mut built = layer();
        for (directives, tpm) in [
            ("# vk: tpm=on\n", true),
            ("", true),
            ("# vk: tpm=off\n", false),
        ] {
            let stage = parsed(&format!("{directives}{WINISO}"));
            check_stage(&stage[0], Path::new("/ctx"), false).unwrap();
            machine_directives(&stage[0], &mut built).unwrap();
            assert_eq!(built.tpm, tpm, "{directives}");
        }
        built.bios = true;
        for directives in ["# vk: tpm=on\n", "# vk: firmware=uefi-secboot\n"] {
            let stage = parsed(&format!("{directives}{WINISO}"));
            assert!(
                machine_directives(&stage[0], &mut built).is_err(),
                "{directives}"
            );
        }
        machine_directives(&parsed(&format!("# vk: tpm=off\n{WINISO}"))[0], &mut built).unwrap();
        assert_eq!(disk_size("60G").unwrap(), 60 << 30);
        let err = refusal("FROM base --drivers=x\n");
        assert!(
            err.contains("--drivers applies to a winiso: stage only"),
            "{err}"
        );
        let ok = parsed(&format!(
            "{WINISO}ENV A=1 B=cost$\nWORKDIR C:/app\nSHELL [\"powershell\", \"-Command\"]\n\
             RUN --reboot=always a\nCOPY a b C:/app/\nLABEL x=y\n"
        ));
        check_stage(&ok[0], Path::new("/ctx"), false).unwrap();
        // --build-net none leaves a step no network to ask for.
        let networked = parsed(&format!("{WINISO}RUN --network=default a\n"));
        check_stage(&networked[0], Path::new("/ctx"), false).unwrap();
        let err = check_stage(&networked[0], Path::new("/ctx"), true).unwrap_err();
        assert!(
            format!("{err:#}").contains("--build-net none forbids it"),
            "{err:#}"
        );
        let unactivated = parsed(&format!("# vk: activate=off generalize=on\n{WINISO}"));
        check_stage(&unactivated[0], Path::new("/ctx"), true).unwrap();
        let activated = parsed(&format!("# vk: activate=online\n{WINISO}"));
        check_stage(&activated[0], Path::new("/ctx"), false).unwrap();
        let err = check_stage(&activated[0], Path::new("/ctx"), true).unwrap_err();
        assert!(
            format!("{err:#}").contains("--build-net none forbids it"),
            "{err:#}"
        );
        let offline = parsed(&format!("{WINISO}RUN --network=none a\nRUN a\n"));
        check_stage(&offline[0], Path::new("/ctx"), true).unwrap();
    }

    #[test]
    fn a_command_line_is_the_shell_and_its_text_or_the_arguments_quoted() {
        let shell: Vec<String> = DEFAULT_SHELL.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            command_line(&shell, &Cmdline::Shell("echo a & echo b".into())),
            "cmd /S /C echo a & echo b"
        );
        assert_eq!(
            command_line(&shell, &Cmdline::Exec(vec!["a b".into(), "c".into()])),
            "\"a b\" c"
        );
    }

    #[test]
    fn cmd_is_recorded_as_a_command_line_and_cmd_empty_clears_it() {
        let cmd = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Cmd(cmd) = &stages[0].body[0] else {
                unreachable!()
            };
            cmd.clone()
        };
        let powershell = vec!["powershell".to_string(), "-Command".to_string()];
        assert_eq!(
            provision(&powershell, &cmd("CMD a b")).as_deref(),
            Some("powershell -Command a b")
        );
        // MSVCRT quoting: a blank quotes the argument, a quote is escaped.
        assert_eq!(
            provision(&powershell, &cmd(r#"CMD ["setup.cmd", "a \"b\" c"]"#)).as_deref(),
            Some(r#"setup.cmd "a \"b\" c""#)
        );
        assert_eq!(provision(&powershell, &cmd("CMD []")), None);
    }

    #[test]
    fn a_service_reads_its_provisioning_from_the_layer_record() {
        let dir = scratch("prov");
        for (agent, linux) in [("qemu-ga", false), ("vk-agent", true)] {
            let manifest =
                format!(r#"{{"firmware":"bios","disks":["disk.qcow2"],"agent":"{agent}"}}"#);
            std::fs::write(dir.join(crate::uefi::MANIFEST), manifest).unwrap();
            let none = provisioning(&dir).unwrap();
            assert_eq!((none.provision, none.workdir), (None, None));
            assert_eq!(none.linux, linux);
        }
        let mut record = serde_json::to_value(Layer {
            key: "c".repeat(64),
            workdir: Some(r"C:\vk".into()),
            provision: Some(command_line(
                &["powershell".into(), "-Command".into()],
                &Cmdline::Shell(r"C:\vk\join.ps1".into()),
            )),
            ..layer()
        })
        .unwrap();
        record["version"] = LAYER_RECORD_VERSION.into();
        std::fs::write(dir.join(LAYER_RECORD), record.to_string()).unwrap();
        let read = provisioning(&dir).unwrap();
        assert_eq!(
            read.provision.as_deref(),
            Some(r"powershell -Command C:\vk\join.ps1")
        );
        assert_eq!(read.workdir.as_deref(), Some(r"C:\vk"));
        // A record this vk does not read is an error, not an image without provisioning.
        std::fs::write(dir.join(LAYER_RECORD), "{}").unwrap();
        assert!(provisioning(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Server 2003 layer refuses a step before it boots anything.
    #[test]
    fn a_server_2003_layer_takes_no_step() {
        let refs = Refs::default();
        let steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: Path::new("/nonexistent"),
            registry: None,
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let nt5 = Layer {
            bios: true,
            nt5: true,
            ..layer()
        };
        let dir = Path::new("/nonexistent");
        let err = make_step(&nt5, dir, dir, &steps, false, |_, _, _| Ok(())).unwrap_err();
        assert!(err.to_string().contains("takes no build step"), "{err}");
    }

    /// Only Server 2003 writes `nt5` to both `vm.json` and the layer record.
    /// Derived stages inherit it through the record.
    #[test]
    fn nt5_rides_in_the_bundle_and_the_layer_record() {
        let plain = bundle_manifest(&layer(), 2, "4G");
        assert!(!plain.as_object().unwrap().contains_key("nt5"));
        let nt5 = Layer {
            key: "c".repeat(64),
            bios: true,
            nt5: true,
            ..layer()
        };
        let manifest = bundle_manifest(&nt5, 2, "4G");
        assert_eq!(
            (manifest["firmware"].as_str(), manifest["nt5"].as_bool()),
            (Some("bios"), Some(true))
        );
        let dir = scratch("nt5");
        for (layer, want) in [
            (nt5, true),
            (
                Layer {
                    key: "c".repeat(64),
                    ..layer()
                },
                false,
            ),
        ] {
            let mut record = serde_json::to_value(&layer).unwrap();
            assert_eq!(record.as_object().unwrap().contains_key("nt5"), want);
            record["version"] = LAYER_RECORD_VERSION.into();
            std::fs::write(dir.join(LAYER_RECORD), record.to_string()).unwrap();
            assert_eq!(read_layer(&dir).unwrap().nt5, want);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_paths_land_under_the_workdir() {
        assert_eq!(absolute("C:\\vk\\a", Some("D:\\x")), "C:\\vk\\a");
        assert_eq!(absolute("a.txt", Some("C:\\app\\")), "C:\\app\\a.txt");
        assert_eq!(absolute("a.txt", None), "C:\\a.txt");
        assert_eq!(absolute("/app/a.txt", Some("D:\\x")), "C:\\app\\a.txt");
        assert_eq!(absolute("\\app", None), "C:\\app");
        assert_eq!(absolute("sub/dir", Some("C:\\app")), "C:\\app\\sub\\dir");
        assert_eq!(absolute("\\\\srv\\share", None), "\\\\srv\\share");
    }

    #[test]
    fn a_copy_lands_in_a_directory_or_on_its_destination() {
        assert!(names_dir("C:\\app\\") && names_dir(".") && names_dir("x\\.."));
        assert!(!names_dir("C:\\app\\a.txt"));
        assert_eq!(
            copy_target("C:\\app\\", "sub/b.ps1", true),
            "C:\\app\\sub\\b.ps1"
        );
        assert_eq!(
            copy_target("C:\\app\\a.ps1", "x.ps1", false),
            "C:\\app\\a.ps1"
        );
        assert_eq!(copy_target("C:\\work\\..\\..", "a.txt", true), "C:\\a.txt");
        assert_eq!(
            copy_target("\\\\srv\\share\\.\\x\\..", "a.txt", true),
            "\\\\srv\\share\\a.txt"
        );
    }

    #[test]
    fn a_new_attempt_at_a_layer_clears_the_dead_attempts_before_it() {
        let layers = std::env::temp_dir().join(format!("vk-winbuild-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&layers);
        let live = format!("k.tmp-{}", std::process::id());
        for dir in [
            "k.tmp-999999999",
            "k.tmp-999999999.7",
            live.as_str(),
            "other.tmp-999999999",
            "k",
        ] {
            std::fs::create_dir_all(layers.join(dir).join("run")).unwrap();
        }
        clear_attempts(&layers, "k");
        let mut left: Vec<String> = std::fs::read_dir(&layers)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want = vec!["k".to_string(), live, "other.tmp-999999999".to_string()];
        want.sort();
        assert_eq!(left, want);
        let _ = std::fs::remove_dir_all(&layers);
    }

    #[test]
    fn a_step_key_covers_secure_boot_and_is_unchanged_without_it() {
        let base = layer();
        // Without Secure Boot, the key the cache always had for this step.
        let v1 = format!("winbuild-step-v1\0{}\0COPY\0x\0[]\0None", base.key);
        assert_eq!(
            step_key(&base, "COPY\0x"),
            hex(&Sha256::digest(v1.as_bytes()))
        );
        let mut secure_boot = layer();
        secure_boot.secure_boot = true;
        assert_ne!(
            step_key(&base, "COPY\0x"),
            step_key(&secure_boot, "COPY\0x")
        );
    }

    #[test]
    fn a_step_key_covers_what_env_and_workdir_left_it_to_make() {
        let base = layer();
        let key = step_key(&base, "COPY\0x");
        assert_eq!(key, step_key(&base, "COPY\0x"));
        assert_ne!(key, step_key(&base, "COPY\0y"));
        let mut env = layer();
        env.unsaved_env.push(("A".into(), "1".into()));
        assert_ne!(key, step_key(&env, "COPY\0x"));
        let mut workdir = layer();
        workdir.workdir = Some("C:\\app".into());
        // A workdir made by an earlier step is in the material of the steps that use it.
        assert_eq!(key, step_key(&workdir, "COPY\0x"));
        workdir.unmade_workdir = true;
        assert_ne!(key, step_key(&workdir, "COPY\0x"));
        // Network access changes the step's cache material.
        assert_ne!(
            run_material(&base, "a", "auto", true),
            run_material(&base, "a", "auto", false)
        );
    }

    #[test]
    fn env_and_workdir_are_made_with_their_quotes_doubled() {
        assert_eq!(prepare_script(&[], None), None);
        let script = prepare_script(&[("A".into(), "it's".into())], Some("C:\\a'b")).unwrap();
        assert_eq!(
            script,
            "$ErrorActionPreference = 'Stop'\n\
             [Environment]::SetEnvironmentVariable('A', 'it''s', 'Machine')\n\
             New-Item -ItemType Directory -Force -Path 'C:\\a''b' | Out-Null\n"
        );
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }

    /// A fresh directory for one test.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-winbuild-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    /// A `FROM` reaching outside the context — absolute, through `..`, or through a symlink
    /// out — is refused, for a bundle and for a `winiso:` or `iso:` medium or any drivers ISO
    /// alike, and so is a bundle inside it; image references and other paths inside pass.
    #[test]
    fn a_from_outside_the_context_is_refused() {
        let root = scratch("confined");
        let context = root.join("ctx");
        std::fs::create_dir_all(context.join("out")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::fs::write(root.join("elsewhere/a.iso"), "").unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), context.join("link")).unwrap();
        let pin = format!("@sha256:{}", "a".repeat(64));
        for ok in [
            "FROM debian:13\n".to_string(),
            "FROM out\n".to_string(),
            format!("FROM winiso:ws.iso{pin} --drivers=v.iso{pin}\n"),
            format!("FROM iso:a.iso{pin}\n"),
            format!("FROM iso:https://example.org/../a.iso{pin}\n"),
        ] {
            check_confined(&ok, &context).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        }
        for refused in [
            "FROM ../ctx/out\n".to_string(),
            "FROM /abs/bundle\n".to_string(),
            "FROM link\n".to_string(),
            // A base is never downloaded: this is a path.
            "FROM https://example.org/../b\n".to_string(),
            format!("FROM winiso:/etc/passwd{pin} --drivers=v.iso{pin}\n"),
            format!("FROM iso:/etc/passwd{pin}\n"),
            format!("FROM iso:../a.iso{pin}\n"),
            format!("FROM iso:link/a.iso{pin}\n"),
            format!("FROM winiso:ws.iso{pin} --drivers=../v.iso{pin}\n"),
            format!(
                "FROM winiso:ws.iso{pin} --drivers=v.iso{pin} --serial-rng-drivers=../o.iso{pin}\n"
            ),
            format!("FROM debian:13\nFROM winiso:a/../../x.iso{pin} --drivers=v.iso{pin}\n"),
        ] {
            assert!(check_confined(&refused, &context).is_err(), "{refused}");
        }
        // A bundle names its layer by key alone: a job may not build on one, even its own.
        std::fs::write(
            context.join("out").join(LAYER_RECORD),
            serde_json::json!({ "version": LAYER_RECORD_VERSION, "key": "a".repeat(64) })
                .to_string(),
        )
        .unwrap();
        let err = format!("{:#}", check_confined("FROM out\n", &context).unwrap_err());
        assert!(err.contains("not on a bundle"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_sources_walk_directories_relative_to_the_context() {
        let ctx = scratch("walk");
        std::fs::create_dir_all(ctx.join("scripts/sub")).unwrap();
        std::fs::write(ctx.join("one.ps1"), "1").unwrap();
        std::fs::write(ctx.join("scripts/a.ps1"), "a").unwrap();
        std::fs::write(ctx.join("scripts/sub/b.ps1"), "b").unwrap();
        std::os::unix::fs::symlink(ctx.join("one.ps1"), ctx.join("scripts/link.ps1")).unwrap();
        let (files, has_dir) = copy_sources(&ctx, &["one.ps1".into()]).unwrap();
        assert_eq!(files, vec![("one.ps1".to_string(), ctx.join("one.ps1"))]);
        assert!(!has_dir);
        let (files, has_dir) = copy_sources(&ctx, &["scripts".into()]).unwrap();
        let names: Vec<&str> = files.iter().map(|(rel, _)| rel.as_str()).collect();
        assert_eq!(names, vec!["a.ps1", "link.ps1", "sub/b.ps1"]);
        assert_eq!(files[1].1, ctx.join("one.ps1"));
        assert!(has_dir);
        assert!(copy_sources(&ctx, &["missing".into()]).is_err());
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn copy_sources_stay_inside_the_context() {
        let root = scratch("escape");
        let ctx = root.join("ctx");
        std::fs::create_dir_all(ctx.join("dir")).unwrap();
        std::fs::write(root.join("secret"), "s").unwrap();
        std::fs::write(ctx.join("ok"), "o").unwrap();
        let refused = |sources: &[&str]| {
            let sources: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
            copy_sources(&ctx, &sources).is_err()
        };
        assert!(refused(&["../secret"]));
        assert!(refused(&["dir/../../secret"]));
        assert!(refused(&[root.join("secret").to_str().unwrap()]));
        std::os::unix::fs::symlink(root.join("secret"), ctx.join("out")).unwrap();
        assert!(refused(&["out"]));
        std::os::unix::fs::symlink(root.join("secret"), ctx.join("dir/out")).unwrap();
        assert!(refused(&["dir"]));
        std::fs::remove_file(ctx.join("dir/out")).unwrap();
        // A symlinked directory, here a loop, is not followed.
        std::os::unix::fs::symlink(&ctx, ctx.join("dir/loop")).unwrap();
        assert!(refused(&["dir"]));
        assert!(!refused(&["ok"]));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_copy_key_covers_where_each_file_lands() {
        let ctx = scratch("copykey");
        std::fs::write(ctx.join("a.txt"), "a").unwrap();
        let plan = |dest: &str, workdir: Option<&str>| {
            let copy = parser::Copy {
                sources: vec!["a.txt".into()],
                dest: dest.into(),
                json: false,
                from: None,
                chown: None,
                chmod: None,
                link: false,
                add: None,
                extra_flags: Vec::new(),
            };
            let (targets, material) = copy_plan(&copy, &ctx, workdir).unwrap();
            let targets: Vec<String> = targets.into_iter().map(|(t, _)| t).collect();
            (targets, material)
        };
        // `C:/app` and `C:/app/` make different layers: a file `app`, or `app\a.txt`.
        let (file, file_key) = plan("C:/app", None);
        let (dir, dir_key) = plan("C:/app/", None);
        assert_eq!(file, vec!["C:\\app"]);
        assert_eq!(dir, vec!["C:\\app\\a.txt"]);
        assert_ne!(file_key, dir_key);
        let (here, here_key) = plan(".", Some("C:\\work"));
        assert_eq!(here, vec!["C:\\work\\a.txt"]);
        assert_ne!(here_key, plan(".", Some("C:\\other")).1);
        std::fs::write(ctx.join("a.txt"), "b").unwrap();
        assert_ne!(dir_key, plan("C:/app/", None).1);
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn the_last_step_is_the_last_run_or_copy_or_the_save_after_it() {
        let last = |text: &str| last_step(&parsed(text)[0].body);
        assert_eq!(last("FROM b\nRUN a\nCOPY x C:/\nCMD c\n"), 1);
        assert_eq!(last("FROM b\nRUN a\nENV A=1\nRUN b\n"), 2);
        assert_eq!(last("FROM b\nRUN a\nWORKDIR C:/w\n"), 2);
        assert_eq!(last("FROM b\nENV A=1\n"), 1);
        assert_eq!(last("FROM b\nCMD c\n"), 1);
    }

    #[test]
    fn a_stage_activates_anew_each_period_and_falls_back_on_the_previous_activation() {
        let period = ACTIVATE_PERIOD;
        let plain = "0".repeat(64);
        assert_eq!(
            activate_material(&plain, 5 * period),
            activate_material(&plain, 6 * period - 1)
        );
        assert_ne!(
            activate_material(&plain, 6 * period - 1),
            activate_material(&plain, 6 * period)
        );
        // Another parent renews at another time: this one an hour (0xe10 seconds) earlier.
        let shifted = format!("00000e10{}", "0".repeat(56));
        assert_eq!(
            activate_material(&shifted, 6 * period - 3600),
            activate_material(&plain, 6 * period)
        );
        assert_ne!(
            activate_material(&shifted, 6 * period - 3601),
            activate_material(&shifted, 6 * period - 3600)
        );

        let root = scratch("activate");
        let cache = root.join("cache");
        let mut parent = layer();
        parent.key = plain.clone();
        let parent_dir = cache.join("layers").join(&parent.key);
        parent.disk = parent_dir.join("disk.qcow2");
        std::fs::create_dir_all(&parent_dir).unwrap();
        std::fs::write(&parent.disk, vec![0; 1 << 20]).unwrap();
        std::fs::write(parent_dir.join("complete"), "").unwrap();
        let seed = |now: u64| {
            let key = step_key(&parent, &activate_material(&parent.key, now));
            let dir = cache.join("layers").join(&key);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("disk.qcow2"), vec![0; 1 << 20]).unwrap();
            std::fs::write(dir.join("complete"), "").unwrap();
            std::fs::write(dir.join(EVALUATION), "{}").unwrap();
            key
        };
        let refs = Refs::default();
        let steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: &cache,
            registry: None,
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let now = 10 * period;
        let unreachable = |_: &mut Layer, _: &str| -> Result<()> { bail!("no servers") };

        // With no cached activation, return the renewal error.
        let mut built = parent.clone();
        let err = activate_step(&mut built, &steps, now, unreachable).unwrap_err();
        assert!(format!("{err:#}").contains("no servers"), "{err:#}");
        // An activation three periods old is too old to build on.
        seed(now - 3 * period);
        assert!(activate_step(&mut built, &steps, now, unreachable).is_err());
        assert_eq!(built.key, parent.key);
        // Two periods cover a full period of failed renewals.
        let older = seed(now - 2 * period);
        activate_step(&mut built, &steps, now, unreachable).unwrap();
        assert_eq!(built.key, older);
        // Prefer the newer fallback.
        let mut built = parent.clone();
        let previous = seed(now - period);
        activate_step(&mut built, &steps, now, unreachable).unwrap();
        assert_eq!(built.key, previous);
        // A current cache hit needs no fallback.
        let current = seed(now);
        assert_ne!(current, previous);
        let mut built = parent.clone();
        activate_step(&mut built, &steps, now, |layer, material| {
            step(layer, material, &steps, true, |_, _, _| bail!("not cached"))
        })
        .unwrap();
        assert_eq!(built.key, current);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn has_step_finds_a_layer_the_build_cache_holds() {
        let root = scratch("has-step");
        let cache = root.join("cache");
        std::fs::create_dir_all(cache.join("layers")).unwrap();
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let mut parent = layer();
        parent.key = "0".repeat(64);
        let refs = Refs::default();
        let mut steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: &cache,
            registry: Some(&rg),
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let material = activate_material(&parent.key, 0);
        assert!(!has_step(&parent, &material, &steps));

        let raw = root.join("base.raw");
        std::fs::write(&raw, vec![0; 1 << 20]).unwrap();
        let disk = root.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &raw).unwrap();
        let key = step_key(&parent, &material);
        crate::wincache::push(
            &rg,
            &key,
            &disk,
            &Default::default(),
            None,
            serde_json::json!({"password": "pa"}),
        )
        .unwrap();
        assert!(has_step(&parent, &material, &steps));
        // A build that does not pull layers cannot build on it.
        steps.pull = false;
        assert!(!has_step(&parent, &material, &steps));
        // Nor on one here through a link.
        let here = cache.join("layers").join(&key);
        std::fs::create_dir_all(&here).unwrap();
        std::os::unix::fs::symlink(&raw, here.join("complete")).unwrap();
        assert!(!has_step(&parent, &material, &steps));
        std::fs::remove_file(here.join("complete")).unwrap();
        std::fs::write(here.join("complete"), b"").unwrap();
        assert!(has_step(&parent, &material, &steps));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_last_steps_evaluation_reaches_the_bundle() {
        let root = scratch("evaluation");
        let (base, cache, out) = (root.join("base"), root.join("cache"), root.join("out"));
        // A bundle to build FROM, its layer in the cache.
        let mut parent = layer();
        parent.key = "b".repeat(64);
        let parent_dir = cache.join("layers").join(&parent.key);
        parent.disk = parent_dir.join("disk.qcow2");
        std::fs::create_dir_all(&parent_dir).unwrap();
        std::fs::write(&parent.disk, vec![0; 1 << 20]).unwrap();
        std::fs::write(parent_dir.join("complete"), "").unwrap();
        write_bundle(&parent, 2, "4G", Default::default(), &base).unwrap();
        // The target's last step (saving its ENV), cached with what Windows said then.
        let mut saving = bundle_layer(&base, &cache, None, &Refs::default()).unwrap();
        saving.unsaved_env.push(("A".into(), "1".into()));
        let key = step_key(&saving, "SAVE");
        let step = cache.join("layers").join(&key);
        std::fs::create_dir_all(&step).unwrap();
        std::fs::write(step.join("disk.qcow2"), vec![0; 1 << 20]).unwrap();
        std::fs::write(step.join("complete"), "").unwrap();
        let evaluation = crate::wineval::Evaluation {
            eval_expires: Some(2_000_000_000),
            activate_by: None,
        };
        std::fs::write(
            step.join(EVALUATION),
            serde_json::to_string(&evaluation).unwrap(),
        )
        .unwrap();

        let opts = Options {
            dockerfile: root.join("Dockerfile"),
            context: root.clone(),
            target: None,
            out: out.clone(),
            cpus: 2,
            mem: "4G".into(),
            net: crate::build::BuildNet::All,
            reinstall: false,
            registry: None,
            media_registry: Err(crate::winiso::NO_REGISTRY.to_string()),
            approved_media: None,
            pipeline: None,
            scope: None,
            chunk_dirs: ChunkDirs::default(),
            pull_layers: true,
            ceiling: None,
        };
        let refs = Refs::default();
        let media_dir = cache.join("winiso");
        let downloads = crate::build::add::Fetch::offline();
        let mut build = Build {
            opts: &opts,
            cache: &cache,
            media: crate::winiso::MediaSource {
                dir: &media_dir,
                registry: Err(crate::winiso::NO_REGISTRY),
                approved: None,
                space: None,
                downloads: &downloads,
            },
            built: HashMap::new(),
            reinstalled: Vec::new(),
            refs: &refs,
        };
        let stages = parsed("FROM ./base\nENV A=1\n");
        let built = build_stage(&mut build, &stages, 0, true).unwrap();
        assert_eq!(built.key, key);
        let read = read_evaluation(&cache.join("layers").join(&built.key));
        assert_eq!(read, evaluation);
        write_bundle(&built, 2, "4G", read, &out).unwrap();
        assert_eq!(bundle_evaluation(&out), evaluation);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Two services over one pulled layer read it from the directory the first was built with,
    /// though another has its path when the second is.
    #[test]
    fn a_later_build_keeps_the_chunk_directories_already_held() {
        if crate::testutil::rerun_alone(
            "winbuild::tests::a_later_build_keeps_the_chunk_directories_already_held",
        ) {
            return;
        }
        let homes = crate::testutil::Homes::new("later-build");
        let root = homes.dir();
        let cache = crate::run::windows_cache().unwrap();
        let chunks = root.join("chunks");
        std::fs::create_dir(&chunks).unwrap();
        let mut parent = layer();
        parent.key = "b".repeat(64);
        let entry = cache.join("layers").join(&parent.key);
        parent.disk = entry.join("disk.vk_ro_img");
        crate::registry::write_vk_ro_img(&parent.disk, 1 << 20, 0, &chunks, &[]).unwrap();
        std::fs::write(entry.join("complete"), "").unwrap();
        write_bundle(&parent, 2, "4G", Default::default(), &root.join("base")).unwrap();
        std::fs::write(root.join("Dockerfile"), "FROM ./base\n").unwrap();
        let service = |out: &str, chunk_dirs| {
            build(&Options {
                dockerfile: root.join("Dockerfile"),
                context: root.to_path_buf(),
                target: None,
                out: root.join(out),
                cpus: 2,
                mem: "4G".into(),
                net: crate::build::BuildNet::All,
                reinstall: false,
                registry: None,
                media_registry: Err(crate::winiso::NO_REGISTRY.to_string()),
                approved_media: None,
                pipeline: None,
                scope: None,
                chunk_dirs,
                pull_layers: true,
                ceiling: None,
            })
            .unwrap()
        };
        let first = service("a", ChunkDirs::default());
        std::fs::rename(&chunks, root.join("away")).unwrap();
        std::fs::create_dir(&chunks).unwrap();
        let second = service("b", first.chunk_dirs.clone());
        let away = vk_fs::Dir::open(&root.join("away")).unwrap();
        for held in [&first, &second] {
            let dir = held.chunk_dirs.get(&parent.disk).unwrap();
            assert!(dir.same(&away).unwrap());
        }
    }

    #[test]
    fn a_bundle_names_its_layer_and_the_cache_supplies_the_disk() {
        let root = scratch("bundle");
        let (bundle, cache) = (root.join("out"), root.join("cache"));
        let key = "a".repeat(64);
        let mut built = layer();
        built.key = key.clone();
        built.disk = cache.join("layers").join(&key).join("disk.qcow2");
        built.password = "secret".into();
        built.env = vec![("A".into(), "1".into())];
        built.workdir = Some("C:\\app".into());
        built.generalized = true;
        built.provision = Some("cmd /S /C setup.cmd".into());
        built.tpm = true;
        std::fs::create_dir_all(cache.join("layers").join(&key)).unwrap();
        std::fs::write(&built.disk, vec![0; 1 << 20]).unwrap();
        let evaluation = crate::wineval::Evaluation {
            eval_expires: Some(1_000_000_000),
            activate_by: None,
        };
        write_bundle(&built, 2, "4G", evaluation, &bundle).unwrap();
        assert_eq!(bundle_evaluation(&bundle), evaluation);
        let manifest = crate::uefi::Bundle::open(&bundle).unwrap().manifest;
        assert!(manifest.tpm, "the image's machines have a TPM");
        let record = std::fs::read_to_string(bundle.join(LAYER_RECORD)).unwrap();
        assert!(
            !record.contains("secret") && !record.contains("disk.qcow2"),
            "{record}"
        );
        assert!(!bundle.join(format!("{LAYER_RECORD}.tmp")).exists());
        let err = format!(
            "{:#}",
            bundle_layer(&bundle, &cache, None, &Refs::default()).unwrap_err()
        );
        assert!(err.contains("gone from the build cache"), "{err}");
        let step = cache.join("layers").join(&key);
        std::fs::write(step.join("complete"), "").unwrap();
        let loaded = bundle_layer(&bundle, &cache, None, &Refs::default()).unwrap();
        assert_eq!(loaded.disk, step.join("disk.qcow2"));
        assert_eq!(loaded.password, "secret");
        assert!(loaded.generalized);
        assert_eq!(loaded.provision, built.provision);
        // A layer recording its own password, as one pulled from another host does, wins over
        // the bundle's.
        std::fs::write(step.join("admin-password"), "theirs\n").unwrap();
        assert_eq!(
            bundle_layer(&bundle, &cache, None, &Refs::default())
                .unwrap()
                .password,
            "theirs"
        );
        std::fs::remove_file(step.join("admin-password")).unwrap();
        // A step on it keys as one on the layer the bundle recorded.
        assert_eq!(step_key(&loaded, "RUN\0x"), step_key(&built, "RUN\0x"));
        assert_eq!((loaded.env, loaded.workdir), (built.env, built.workdir));
        let refused = [
            (record.replace(&key, "../../etc"), "not a layer key"),
            (
                record.replace("\"version\": 1", "\"version\": 2"),
                "version 2",
            ),
            (record.replace("\"1\"", "\"a\\\"b\""), "cannot hold quotes"),
            (
                record.replace("\"1\"", "\"a\\r\\nb\""),
                "cannot hold quotes",
            ),
        ];
        for (forged, want) in refused {
            assert_ne!(forged, record, "{want}");
            std::fs::write(bundle.join(LAYER_RECORD), forged).unwrap();
            let err = format!(
                "{:#}",
                bundle_layer(&bundle, &cache, None, &Refs::default()).unwrap_err()
            );
            assert!(err.contains(want), "{want}: {err}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bundle_on_the_installed_base_finds_its_disk_in_the_winiso_cache() {
        let root = scratch("bundle-base");
        let (bundle, cache) = (root.join("out"), root.join("cache"));
        let key = "b".repeat(64);
        let settled = cache.join("winiso").join("settled").join(&key);
        std::fs::create_dir_all(&settled).unwrap();
        std::fs::write(settled.join("base.json"), r#"{"password": "the base's"}"#).unwrap();
        std::fs::create_dir_all(&bundle).unwrap();
        let mut record = serde_json::to_value(layer()).unwrap();
        record["key"] = key.clone().into();
        record["version"] = LAYER_RECORD_VERSION.into();
        std::fs::write(bundle.join(LAYER_RECORD), record.to_string()).unwrap();
        std::fs::write(bundle.join("admin-password"), "pw\n").unwrap();
        let refs = Refs::default();
        let loaded = bundle_layer(&bundle, &cache, None, &refs).unwrap();
        assert_eq!(loaded.disk, settled.join("disk.qcow2"));
        // Both places its layer may be were referenced before they were looked at.
        assert!(refs.holds(&cache.join("layers").join(&key)) && refs.holds(&settled));
        // The base this host has records the password of its own install, which wins.
        assert_eq!(loaded.password, "the base's");
        // Records predating CMD have no provisioning.
        record.as_object_mut().unwrap().remove("provision");
        std::fs::write(bundle.join(LAYER_RECORD), record.to_string()).unwrap();
        assert_eq!(
            bundle_layer(&bundle, &cache, None, &Refs::default())
                .unwrap()
                .provision,
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A step made here goes to the registry with the password of the layer it was made on and
    /// what Windows said of its licensing; another host's pull gets both back, the password
    /// readable by its owner only.
    #[test]
    fn a_pushed_step_pulls_back_with_its_password_and_evaluation() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("step-registry");
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let raw = root.join("disk.raw");
        std::fs::write(&raw, vec![5u8; 4 << 20]).unwrap();
        let key = "e".repeat(64);
        let made = root.join("a").join("layers").join(&key);
        std::fs::create_dir_all(&made).unwrap();
        crate::qcow2::create_overlay(&made.join(crate::wincache::BUILT_DISK), &raw).unwrap();
        let evaluation = serde_json::json!({"remaining_days": 9});
        std::fs::write(made.join(EVALUATION), evaluation.to_string()).unwrap();
        let mut parent = layer();
        parent.password = "the install's".into();
        push_step(&rg, &key, &made, &parent, &Default::default());

        let cache = root.join("b");
        let dir = cache.join("layers").join(&key);
        let remote = remote_step(&rg, &key).found().unwrap();
        assert_eq!(remote.password, "the install's");
        let refs = Refs::default();
        assert!(pull_step(&rg, &cache, &key, &remote.digest, &refs).unwrap());
        // Over a local store, the view reads the store itself.
        let disk = crate::wincache::layer_disk(&dir).unwrap();
        let from = refs.chunk_dirs().get(&disk).cloned().expect("held");
        let manifest = crate::qcow2::ViewManifest::read(&disk).unwrap();
        let named = vk_fs::Dir::open(manifest.cache_dir()).unwrap();
        assert!(from.same(&named).unwrap());
        assert_eq!(
            crate::wincache::password(&dir).unwrap().as_deref(),
            Some("the install's")
        );
        let mode = std::fs::metadata(dir.join("admin-password"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let pulled: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(EVALUATION)).unwrap()).unwrap();
        assert_eq!(pulled, evaluation);
        assert!(dir.join("complete").exists());
        // A layer the registry lacks is not pulled.
        let absent = "f".repeat(64);
        assert!(remote_step(&rg, &absent).found().is_none());
        assert!(
            !pull_step(
                &rg,
                &cache,
                &absent,
                &format!("sha256:{}", "0".repeat(64)),
                &Refs::default()
            )
            .unwrap()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A layer found in the registry is pulled only when needed, as the manifest it was found
    /// as even once its tag moved; one found here by then is taken unless its password is
    /// another; one gone fails as a [`PullFailed`], which a build answers by taking no layer
    /// from the registry.
    #[test]
    fn a_pending_layer_is_pulled_as_it_was_found() {
        let root = scratch("pending");
        let refs = Refs::default();
        let cache = root.join("cache");
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let push = |key: &str, fill: u8, meta: serde_json::Value| {
            let raw = root.join(format!("{key}-{fill}.raw"));
            std::fs::write(&raw, vec![fill; 4 << 20]).unwrap();
            let made = root.join("other").join(format!("{key}-{fill}"));
            std::fs::create_dir_all(&made).unwrap();
            let disk = made.join(crate::wincache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::wincache::push(&rg, key, &disk, &Default::default(), None, meta).unwrap();
        };
        let pending = |key: &str, digest: String, base: bool| {
            let mut layer = layer();
            layer.key = key.to_string();
            layer.password = "the registry's".into();
            layer.pending = Some(Pending { digest, base });
            layer
        };

        // A step: found, then re-pushed over; the pull still takes what was found.
        let step = "1".repeat(64);
        push(
            &step,
            1,
            serde_json::json!({"password": "one", "evaluation": {"remaining_days": 9}}),
        );
        let found = remote_step(&rg, &step).found().unwrap();
        push(&step, 2, serde_json::json!({"password": "two"}));
        let mut layer = pending(&step, found.digest, false);
        layer.password = found.password;
        ensure(&mut layer, &cache, Some(&rg), &refs).unwrap();
        assert!(layer.pending.is_none());
        assert!(layer.disk.ends_with(crate::wincache::PULLED_DISK));
        let dir = cache.join("layers").join(&step);
        assert_eq!(
            crate::wincache::password(&dir).unwrap().as_deref(),
            Some("one")
        );
        assert!(dir.join(EVALUATION).exists());

        // A base: pulled with its record.
        let base = "2".repeat(64);
        push(&base, 3, serde_json::json!({"password": "pb"}));
        let digest = crate::wincache::remote(&rg, &base).unwrap().unwrap().0;
        let mut layer = pending(&base, digest, true);
        layer.password = "pb".into();
        ensure(&mut layer, &cache, Some(&rg), &refs).unwrap();
        let settled = cache.join("winiso").join("settled").join(&base);
        assert!(settled.join("base.json").is_file());
        assert_eq!(layer.disk, crate::wincache::layer_disk(&settled).unwrap());
        assert_eq!(layer.password, "pb");

        // Already here, from another install, whose password the build has not been using.
        let local = "3".repeat(64);
        let here = cache.join("layers").join(&local);
        std::fs::create_dir_all(&here).unwrap();
        std::fs::write(here.join("complete"), "").unwrap();
        crate::wincache::write_password(&vk_fs::Dir::open(&here).unwrap(), "this host's").unwrap();
        let raw = root.join("local.raw");
        std::fs::write(&raw, vec![9u8; 4 << 20]).unwrap();
        crate::qcow2::create_overlay(&here.join(crate::wincache::BUILT_DISK), &raw).unwrap();
        let mut layer = pending(&local, format!("sha256:{}", "f".repeat(64)), false);
        let err = ensure(&mut layer, &cache, Some(&rg), &refs).unwrap_err();
        assert!(err.chain().any(|c| c.is::<PullFailed>()), "{err:#}");
        // With the same password, it is taken as it is.
        layer.password = "this host's".into();
        ensure(&mut layer, &cache, Some(&rg), &refs).unwrap();
        assert!(layer.pending.is_none());

        // Gone since it was found.
        let gone = "4".repeat(64);
        let mut layer = pending(&gone, format!("sha256:{}", "e".repeat(64)), false);
        let err = ensure(&mut layer, &cache, Some(&rg), &refs).unwrap_err();
        assert!(err.chain().any(|c| c.is::<PullFailed>()), "{err:#}");
        // Still pending: what builds on it next fails as one too, not on a missing disk.
        assert!(layer.pending.is_some());
        assert!(ensure(&mut layer, &cache, Some(&rg), &refs).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A bundle whose layer this host lacks takes it from the registry, with the password and
    /// evaluation that layer was pushed with; one pushed without a password is not taken.
    #[test]
    fn a_bundle_takes_a_missing_layer_from_the_registry() {
        let root = scratch("bundle-registry");
        let (bundle, cache) = (root.join("out"), root.join("cache"));
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let raw = root.join("disk.raw");
        std::fs::write(&raw, vec![5u8; 4 << 20]).unwrap();
        let push = |key: &str, meta: serde_json::Value| {
            let made = root.join("other").join(key);
            std::fs::create_dir_all(&made).unwrap();
            let disk = made.join(crate::wincache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::wincache::push(&rg, key, &disk, &Default::default(), None, meta).unwrap();
        };
        let record_for = |key: &str| {
            let mut record = serde_json::to_value(layer()).unwrap();
            record["key"] = key.into();
            record["version"] = LAYER_RECORD_VERSION.into();
            std::fs::create_dir_all(&bundle).unwrap();
            std::fs::write(bundle.join(LAYER_RECORD), record.to_string()).unwrap();
            std::fs::write(bundle.join("admin-password"), "ours\n").unwrap();
        };

        let key = "c".repeat(64);
        let evaluation = serde_json::json!({"remaining_days": 9});
        push(
            &key,
            serde_json::json!({"password": "theirs", "evaluation": evaluation}),
        );
        record_for(&key);
        let loaded = bundle_layer(&bundle, &cache, Some(&rg), &Refs::default()).unwrap();
        let step = cache.join("layers").join(&key);
        assert_eq!(loaded.disk, crate::wincache::layer_disk(&step).unwrap());
        assert!(!loaded.disk.ends_with(crate::wincache::BUILT_DISK));
        assert_eq!(loaded.password, "theirs");
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(step.join(EVALUATION)).unwrap()).unwrap();
        assert_eq!(written, evaluation);

        let bare = "d".repeat(64);
        push(&bare, serde_json::json!({}));
        record_for(&bare);
        let err = format!(
            "{:#}",
            bundle_layer(&bundle, &cache, Some(&rg), &Refs::default()).unwrap_err()
        );
        assert!(err.contains("gone from the build cache"), "{err}");
        assert!(!cache.join("layers").join(&bare).exists());
        // A step finding either in the registry takes the one with a password, and makes the
        // other again.
        assert_eq!(remote_step(&rg, &key).found().unwrap().password, "theirs");
        assert!(remote_step(&rg, &bare).found().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_generalize_answer_carries_the_password_escaped_and_keys_the_step() {
        let answer = generalize_answer("a&<b");
        assert!(answer.contains("<Value>a&amp;&lt;b</Value>"), "{answer}");
        // The install's own languages stay: a localized Windows has no en-US to switch to.
        assert!(!answer.contains("en-US"), "{answer}");
        let key = |password: &str| {
            step_key(
                &layer(),
                &format!("GENERALIZE\0{}", generalize_answer(password)),
            )
        };
        assert_ne!(key("one"), key("two"));
        assert_eq!(key("one"), key("one"));
    }

    /// A medium of the job's pipeline is pinned to what the job read there, and only that way.
    #[test]
    fn a_stage_installs_from_the_pipeline_s_files() {
        let pin = "ab".repeat(32);
        let text = format!(
            "FROM iso:pipeline/iso/b.iso --kernel=/k --initrd=/i AS linux\n\
             FROM winiso:pipeline/ws.iso --drivers=pipeline/iso/v.iso AS dc\n\
             FROM iso:pipeline/kept.iso@sha256:{pin} --kernel=/k --initrd=/i AS local\n\
             FROM linux\nRUN true\n"
        );
        let files = |target| pipeline_files(&text, target).unwrap();
        // What another stage names may not be there, and is not looked for.
        assert_eq!(files(None), ["iso/b.iso"], "through the stage it builds on");
        assert_eq!(files(Some("dc")), ["iso/v.iso", "ws.iso"]);
        assert!(files(Some("local")).is_empty());
        // Not the build context's to hold.
        check_confined(&text, Path::new("/")).unwrap();

        let of = |text: &str| stages(parser::parse(text).unwrap()).unwrap();
        let pins = (["iso/b.iso", "iso/v.iso", "ws.iso"].iter())
            .enumerate()
            .map(|(i, path)| (path.to_string(), format!("{i}").repeat(64)))
            .collect();
        let mut pinned = of(&text);
        pin_pipeline_files(&mut pinned, 3, Some(&pins)).unwrap();
        assert!(pinned[1].from.image.ends_with("pipeline/ws.iso"), "not its");
        for stage in [1, 2] {
            pin_pipeline_files(&mut pinned, stage, Some(&pins)).unwrap();
        }
        let install = |i: usize| match pinned[i].install(Path::new("/ctx")).unwrap() {
            Some(Install::Linux(source)) => vec![source.iso],
            Some(Install::Windows(source)) => vec![source.iso, source.drivers],
            None => panic!("stage {i} installs nothing"),
        };
        let named = |p: &crate::winiso::Pinned| (p.pipeline.clone(), p.sha256.clone());
        assert_eq!(
            named(&install(0)[0]),
            (Some("iso/b.iso".into()), "0".repeat(64))
        );
        let windows = install(1);
        assert_eq!(named(&windows[0]), (Some("ws.iso".into()), "2".repeat(64)));
        assert_eq!(
            named(&windows[1]),
            (Some("iso/v.iso".into()), "1".repeat(64))
        );
        // One the Dockerfile pins is the context's, whatever its directory is called.
        assert_eq!(named(&install(2)[0]), (None, pin.clone()));

        let refused = |text: &str| {
            format!(
                "{:#}",
                pin_pipeline_files(&mut of(text), 0, None).unwrap_err()
            )
        };
        let outside = refused(&text);
        assert!(outside.contains("a CI job's pipeline"), "{outside}");
        let forged = refused(&format!("FROM iso:pipeline://iso/b.iso@sha256:{pin}\n"));
        assert!(forged.contains("write pipeline/<path>"), "{forged}");
    }
}
