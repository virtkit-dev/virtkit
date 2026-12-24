//! `vk build` of a Dockerfile that installs a system. A stage starts from `FROM winiso:`
//! ([`crate::winiso`]), `FROM iso:` ([`crate::iso`]), an earlier stage or a bundle an earlier build
//! wrote, and each `RUN` or `COPY` is a layer — a qcow2 overlay over the one before, cached by its
//! parent and the instruction — made by booting the guest on it, acting through its agent and
//! powering it off cleanly ([`windows`], [`linux`]). The result is a bundle `vk run` boots, which
//! records its layer so another Dockerfile can build `FROM` it against the same build cache: the
//! record names the layer, and only the cache that made it holds its disk.

mod linux;
pub mod windows;

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::parser::{self, Instruction};
use crate::build::{hex, interp};
use crate::bundle::cache::Lookup;
use crate::bundle::install::Installer;
use vk_core::dockerignore::Ignore;
use vk_ro_img::ChunkDirs;

pub use linux::DEFAULT_SHELL as LINUX_SHELL;

pub use linux::kept_mode;

/// The disk a `FROM winiso:` or `FROM iso:` stage installs onto.
const DEFAULT_DISK: u64 = 40 << 30;

/// How long a booting guest has for its qemu-ga to answer: generous, as a loaded host's
/// nested Windows 11 can take most of 15 minutes per boot, and a guest that powers off is
/// noticed within half a minute anyway.
const AGENT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// A bundle's record of the layer it boots.
pub const LAYER_RECORD: &str = "layer.json";

/// The version of the [`LAYER_RECORD`] format this build writes and reads.
const LAYER_RECORD_VERSION: u64 = 1;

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

/// Reject absolute paths, `..` and symlinks out of `context` in `FROM` paths, including `iso:`,
/// `winiso:` and driver ISOs. Reject bundles even inside `context`. A `FROM` in a Dockerfile
/// supplied by a CI job must not probe the host's files, nor build on a bundle: its layer record
/// names a layer by key alone, which would hand the job any layer of the host's cache or the
/// registry, another project's included. A path naming nothing there is left alone: an image
/// reference or a medium fetched by digest. Media URLs and pipeline files skip the path checks.
/// The build resolves these paths again. The
/// checkout is the job's own and does not change while it prepares, so what is checked here is
/// what is built.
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
        let shown = crate::bundle::media::shown_spec(&from.image);
        for path in paths {
            let p = Path::new(path);
            if p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
                bail!(
                    "FROM {shown}: {} leads outside the build context",
                    crate::bundle::media::shown_spec(path)
                );
            }
            let joined = root.join(p);
            if joined.symlink_metadata().is_ok() {
                inside(&root, &joined).with_context(|| format!("FROM {shown}"))?;
                if layer_record(&joined).is_some() {
                    bail!(
                        "FROM {shown}: a CI job's image builds on a winiso: or iso: medium or an \
                         earlier stage, not on a bundle"
                    );
                }
            }
        }
    }
    Ok(())
}

/// The flags of a `winiso:` stage that name driver ISOs.
const DRIVER_FLAGS: [&str; 2] = ["drivers", "serial-rng-drivers"];

/// The media that a stage's `from` installs from: its ISO, then its driver ISOs. Each item is the
/// scheme and the text that names the medium in the Dockerfile. For the ISO, the text starts with
/// the scheme, `iso:` or `winiso:`. For a driver ISO, the text is the flag's value and the scheme
/// is empty.
fn media_specs(from: &mut parser::From) -> impl Iterator<Item = (&'static str, &mut String)> {
    let scheme = [crate::winiso::SCHEME, crate::iso::SCHEME]
        .into_iter()
        .find(|s| from.image.starts_with(s));
    let windows = scheme == Some(crate::winiso::SCHEME);
    let drivers = (from.extra_flags.iter_mut())
        .filter(move |(k, _)| windows && DRIVER_FLAGS.contains(&k.as_str()))
        .map(|(_, v)| ("", v));
    scheme
        .map(|scheme| (scheme, &mut from.image))
        .into_iter()
        .chain(drivers)
}

/// The pipeline files that the stage `target` of the Dockerfile `text` installs from, as paths
/// without `pipeline/`. Files that only other stages name are left out: they may not exist.
pub fn pipeline_files(text: &str, target: Option<&str>) -> Result<Vec<String>> {
    let mut stages = stages(parser::parse(text)?)?;
    let target = target_index(&stages, target)?;
    let mut paths = Vec::new();
    for stage in built_for(&stages, target) {
        let media = media_specs(&mut stages[stage].from);
        paths.extend(media.filter_map(|(scheme, word)| {
            crate::bundle::media::pipeline_path(&word[scheme.len()..]).map(str::to_string)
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

/// Pin the pipeline files that the stage `target` installs from to their digests in `pins`.
fn pin_pipeline_files(
    stages: &mut [Stage],
    target: usize,
    pins: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<()> {
    for stage in built_for(stages, target) {
        for (scheme, word) in media_specs(&mut stages[stage].from) {
            let mut spec = word[scheme.len()..].to_string();
            crate::bundle::media::pin_pipeline(&mut spec, pins)?;
            *word = format!("{scheme}{spec}");
        }
    }
    Ok(())
}

/// Return the local path of a pinned medium, or `None` for a URL or a pipeline file.
fn medium_path(spec: &str) -> Option<&str> {
    if crate::bundle::media::pipeline_path(spec).is_some() {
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
    /// `--reinstall`: install each `winiso:` or `iso:` stage again, under new cache keys.
    pub reinstall: bool,
    /// The build cache registry the hosts share layers through ([`crate::bundle::cache`]); `None`
    /// keeps them on this host.
    pub registry: Option<crate::config::Registry>,
    /// Registry for fetching install media by digest, or the error to report when a needed
    /// medium is absent from both the build context and media cache.
    pub media_registry: Result<crate::config::Registry, String>,
    /// The only media digests a medium outside the build context may have, for a placed job
    /// ([`crate::bundle::media::MediaSource::approved`]); `None` for any. Files of `pipeline` need
    /// no approval.
    pub approved_media: Option<Vec<String>>,
    /// The pipeline files that the Dockerfile installs from; `None` if it names none, or outside a
    /// CI job.
    pub pipeline: Option<crate::bundle::media::PipelineMedia>,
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
    /// Empty in the record of a captured machine's bundle ([`carry_record`],
    /// [`crate::servicecapture`]), which no build can start from.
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
        crate::bundle::install::pull_base(rg, &winiso, &layer.key, &pending.digest, refs)
            .map_err(|e| e.context(PullFailed::new(&layer.key, "could not be pulled")))?;
        let base = crate::bundle::install::read_base(
            &winiso.join("settled").join(&layer.key),
            &layer.key,
        )?
        .context("a pulled base without its record")?;
        if base.password != layer.password {
            return Err(PullFailed::new(&layer.key, "this host has another install of it").into());
        }
        layer.disk = base.disk;
    } else {
        let dir = cache.join("layers").join(&layer.key);
        if !crate::bundle::cache::has(&dir, "complete")?
            && !pull_step(rg, cache, &layer.key, &pending.digest, refs)?
        {
            return Err(PullFailed::new(&layer.key, "could not be pulled").into());
        }
        if crate::bundle::cache::password(&dir)?.is_some_and(|p| p != layer.password) {
            return Err(PullFailed::new(&layer.key, "this host has another install of it").into());
        }
        layer.disk = crate::bundle::cache::layer_disk(&dir)?;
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
    fn layer(&self, base: crate::bundle::install::Base) -> Layer {
        let (bios, nt5, linux) = match self {
            Install::Windows(source) => (source.bios(), source.nt5(), false),
            Install::Linux(source) => (source.bios, false, true),
        };
        let shell: &[&str] = if linux {
            &linux::DEFAULT_SHELL
        } else {
            &windows::DEFAULT_SHELL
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
/// Refuse a target based on a container image, which has no system of its own to boot.
pub fn target_runs_linux(text: &str, target: Option<&str>, context: &Path) -> Result<bool> {
    let stages = stages(parser::parse(text)?)?;
    let mut index = target_index(&stages, target)?;
    while let Some(parent) = named_stage(&stages, index, &stages[index].from.image) {
        index = parent;
    }
    let image = &stages[index].from.image;
    let medium = [crate::iso::SCHEME, crate::winiso::SCHEME]
        .iter()
        .any(|scheme| image.starts_with(scheme));
    if !medium && layer_record(&context.join(image)).is_none() {
        bail!(
            "the target stage builds on {}, which is not an installed system: start it from \
             winiso:, iso: or an earlier stage, or build a container image from a Dockerfile \
             of its own",
            crate::bundle::media::shown_spec(image)
        );
    }
    Ok(runs_linux(&stages, index, context))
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
/// for [`windows::check_stage`] to refuse.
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
/// Windows needs is refused up front, rather than left to fail the install late and obscurely.
/// A `linux` stage has no such minimum.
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
/// caller that must keep them past the build ([`crate::bundle::cache::gc`]), with the directories a
/// VM over the bundle reads its chunks from.
pub fn build(opts: &Options) -> Result<crate::bundle::cache::HeldEntries> {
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
fn build_with(opts: &Options) -> Result<crate::bundle::cache::HeldEntries> {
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
    let media = crate::bundle::media::MediaSource {
        dir: &media_dir,
        registry: opts.media_registry.as_ref().map_err(String::as_str),
        approved: opts.approved_media.as_deref(),
        downloads: &downloads,
        pipeline: opts.pipeline.as_ref(),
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
    let evaluation = windows::read_evaluation(&cache.join("layers").join(&layer.key));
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

/// Whether a `RUN` has a network: none unless it says `--network=default`.
fn network_mode(run: &parser::Run) -> Result<bool> {
    match run.network.as_deref() {
        None | Some("none") => Ok(false),
        Some("default") => Ok(true),
        Some(other) => bail!("RUN --network={other}: expected default or none"),
    }
}

/// What one `vk build` keeps across the stages it builds.
struct Build<'a> {
    opts: &'a Options,
    /// The layer cache.
    cache: &'a Path,
    /// Where install media come from.
    media: crate::bundle::media::MediaSource<'a>,
    /// The stages built so far, by index.
    built: HashMap<usize, Layer>,
    /// Original install keys seen by `--reinstall` in this build.
    reinstalled: Vec<String>,
    /// The cache entries this build uses, referenced against [`crate::bundle::cache::gc`].
    refs: &'a Refs,
}

/// The cache entries a build references, held until it ends or its caller lets them go.
type Refs = crate::bundle::cache::Refs;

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
        windows::check_stage(stage, &opts.context, no_network)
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
        let base = crate::bundle::install::base(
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
        windows::warn_evaluation(&bundle, &format!("FROM {}", stage.from.image));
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
    } else {
        windows::apply(&mut layer, stage, &label, &opts.context, target, &steps)?;
    }
    b.built.insert(index, layer.clone());
    Ok(layer)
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
    if layer.key.is_empty() {
        bail!(
            "it holds the disks of a VM saved by `vk snapshot --offline`, which no build can start \
             from"
        );
    }
    let step = cache.join("layers").join(&layer.key);
    let settled = cache.join("winiso").join("settled").join(&layer.key);
    // Each referenced before it is looked at, so a sweep cannot take it between the two.
    layer.disk = if refs
        .reference(&step)
        .and_then(|()| crate::bundle::cache::has(&step, "complete"))?
    {
        crate::bundle::cache::layer_disk(&step)?
    } else if let Some(disk) = refs
        .reference(&settled)
        .and_then(|()| crate::bundle::install::cached_base(&cache.join("winiso"), &layer.key))?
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
        crate::bundle::cache::layer_disk(&step)?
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
        if let Some(password) = crate::bundle::cache::password(found)? {
            layer.password = password;
        } else if let Some(base) = crate::bundle::install::read_base(found, &layer.key)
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
    if !layer.key.is_empty()
        && (layer.key.len() != 64
            || !layer
                .key
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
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

/// Copy the Administrator password and [`LAYER_RECORD`] (provisioning and evaluation deadline), if
/// any, from the bundle `dir` to `out`, a bundle of the disks of a machine run from `dir`. The copy
/// names no layer: a build on the original's would lack what the machine wrote.
pub fn carry_record(dir: &Path, out: &Path) -> Result<()> {
    let read = |name: &str| match std::fs::read(dir.join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", dir.join(name).display())),
    };
    if let Some(password) = read("admin-password")? {
        vk_fs::write_atomic(&out.join("admin-password"), &password, 0o600)?;
    }
    // A stray `layer.json` is no record, but one that cannot be read may be.
    read(LAYER_RECORD)?;
    let Some(mut record) = layer_record(dir) else {
        return Ok(());
    };
    read_layer(dir)?;
    record["key"] = "".into();
    let text = serde_json::to_string_pretty(&record)?;
    vk_fs::write_atomic(&out.join(LAYER_RECORD), text.as_bytes(), 0o600)
}

/// Read [`LAYER_RECORD`] from bundle `dir` only if it has a `version`, so a stray
/// `layer.json` does not make a Dockerfile a Windows one.
fn layer_record(dir: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join(LAYER_RECORD)).ok()?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .filter(|record| record.get("version").is_some())
}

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

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

/// The files `sources` (context-relative, files or directories) name: (relative name, path),
/// sorted, and whether a source is a directory. Nothing outside `context` is read: a source
/// or a symlink leading out of it is refused. Follow directory symlinks only as explicit
/// sources. Check `ignored` against each link's own name before resolving it.
fn copy_sources(
    context: &Path,
    sources: &[String],
    ignored: Option<&Ignore>,
) -> Result<(Vec<(String, PathBuf)>, bool)> {
    let context = context
        .canonicalize()
        .with_context(|| format!("build context {}", context.display()))?;
    let mut files = Vec::new();
    let mut has_dir = false;
    for source in sources {
        let relative = Path::new(source);
        let source = crate::build::add::shown_source(source);
        if relative.is_absolute() || relative.components().any(|c| c == Component::ParentDir) {
            bail!("COPY {source}: a source is a path inside the build context");
        }
        let path = context.join(relative);
        if std::fs::symlink_metadata(&path).is_err() {
            bail!("COPY {source}: not found in the build context");
        }
        let named = relative.components().filter(|c| *c != Component::CurDir);
        if !keeps(ignored, &context, &context.join(named.collect::<PathBuf>())) {
            continue;
        }
        let real = inside(&context, &path).with_context(|| format!("COPY {source}"))?;
        if !keeps(ignored, &context, &real) {
            bail!("COPY {source}: leads to what .dockerignore excludes");
        }
        if real.is_dir() {
            has_dir = true;
            walk(&context, &real, ignored, &mut files).with_context(|| format!("COPY {source}"))?;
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

/// Keep `context`, included paths and directories that may contain re-included files.
fn keeps(ignored: Option<&Ignore>, context: &Path, path: &Path) -> bool {
    ignored.is_none_or(|ignored| {
        path == context || ignored.keeps_match(path, ignored.parent_excluded(path))
    })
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
/// cannot loop. Skip excluded links and reject links to excluded files.
fn walk(
    context: &Path,
    root: &Path,
    ignored: Option<&Ignore>,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    let excludes = |path: &Path, parent| ignored.is_some_and(|i| i.excluded(path, parent));
    let above = ignored.is_some_and(|i| i.parent_excluded(root));
    let top = root != context && excludes(root, above);
    let mut stack = vec![(root.to_path_buf(), top)];
    while let Some((dir, parent)) = stack.pop() {
        for entry in std::fs::read_dir(&dir).with_context(|| format!("{}", dir.display()))? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            let excluded = excludes(&path, parent);
            if kind.is_dir() {
                if !excluded || ignored.is_some_and(|i| i.could_reinclude_under(&path)) {
                    stack.push((path, excluded));
                }
                continue;
            }
            if excluded {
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
                if !keeps(ignored, context, &real) {
                    bail!("{rel}: a symlink to a file .dockerignore excludes");
                }
                files.push((rel, real));
            } else {
                bail!("{rel}: not a regular file");
            }
        }
    }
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
    let mut cached = crate::bundle::cache::has(&dir, "complete")?;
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
            _lock = crate::bundle::cache::lock(rg, &key, "layer");
            cached = crate::bundle::cache::has(&dir, "complete")?;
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
        let disk = scratch.path().join(crate::bundle::cache::BUILT_DISK);
        crate::qcow2::create_new_overlay(&disk, &layer.disk)?;
        let started = Instant::now();
        let evaluation = match make(layer, &work, &disk) {
            Ok(evaluation) => evaluation,
            Err(e) => {
                // The step's logs stay for whoever reads the error; its disk is no use to them.
                let _ = scratch.dir().at(crate::bundle::cache::BUILT_DISK).unlink();
                return Err(e.context(format!("the step's logs are in {}", work.display())));
            }
        };
        if let Some(evaluation) = evaluation {
            let evaluation = serde_json::to_string(&evaluation)?;
            crate::bundle::cache::write_new(
                scratch.dir(),
                windows::EVALUATION,
                0o666,
                evaluation.as_bytes(),
            )?;
        }
        // Best effort: what is left of it is only in the way.
        let _ = scratch.remove_dir("run");
        crate::bundle::cache::write_password(scratch.dir(), &layer.password)?;
        crate::bundle::cache::write_new(scratch.dir(), "complete", 0o666, b"")?;
        scratch.publish()?;
        eprintln!("virtkit:   done in {}s", started.elapsed().as_secs());
        // A disk built on this host, not pulled, is pushed. A concurrent build here that
        // placed its own first may push the same layer too, which is harmless.
        if let Some(rg) = steps.registry
            && crate::bundle::cache::has(&dir, crate::bundle::cache::BUILT_DISK)?
        {
            push_step(rg, &key, &dir, layer, &steps.refs.chunk_dirs());
        }
    }
    // A layer records the password its install was given, which need not be the one of the
    // layer this host has under it: either may have come from another host.
    let mut evaluated = crate::bundle::cache::has(&dir, windows::EVALUATION)?;
    if let Some(remote) = remote {
        layer.disk = dir.join(crate::bundle::cache::PULLED_DISK);
        layer.pending = Some(Pending {
            digest: remote.digest,
            base: false,
        });
        layer.password = remote.password;
        evaluated |= !remote.meta["evaluation"].is_null();
    } else {
        layer.disk = crate::bundle::cache::layer_disk(&dir)?;
        // A cached layer's disk may stand on entries this build has not referenced yet.
        steps.refs.reference_chain(steps.cache, &layer.disk)?;
        layer.pending = None;
        if let Some(password) = crate::bundle::cache::password(&dir)? {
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
        if let Err(e) = windows::evaluate_cached(layer, &dir, steps) {
            crate::wineval::warn_unread(&e);
        }
    }
    Ok(())
}

/// Remove what earlier attempts at the layer `key` left in `layers`: a failed step keeps its
/// logs (see [`windows::step`]), and a killed build its whole directory. An attempt under way is
/// left alone; the new attempt replaces the logs of the others, however recent.
fn clear_attempts(layers: &Path, key: &str) {
    crate::bundle::cache::clear_dead_scratch(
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
    let (digest, meta) = match crate::bundle::cache::remote(rg, key) {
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
    let chunks = crate::bundle::cache::hold_chunks(cache)?;
    let tmp = chunks.scratch(crate::bundle::cache::LAYERS, key)?;
    let pulled = (|| -> Result<bool> {
        let Some((meta, from)) = crate::bundle::cache::pull(rg, &chunks, key, Some(digest), &tmp)?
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
            crate::bundle::cache::write_new(
                tmp.dir(),
                windows::EVALUATION,
                0o666,
                evaluation.as_bytes(),
            )?;
        }
        crate::bundle::cache::write_new(tmp.dir(), "complete", 0o666, b"")?;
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
/// `dirs` as for [`crate::bundle::cache::push`].
fn push_step(
    rg: &crate::config::Registry,
    key: &str,
    dir: &Path,
    parent: &Layer,
    dirs: &ChunkDirs,
) {
    // A layer Windows did not answer for has no evaluation; one that does not parse is pushed
    // without it too, and the host that pulls it asks Windows again (`evaluate_cached`).
    let evaluation = crate::bundle::cache::read(dir, windows::EVALUATION)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let meta = serde_json::json!({
        "password": parent.password,
        "evaluation": evaluation,
    });
    if let Err(e) = crate::bundle::cache::push(
        rg,
        key,
        &dir.join(crate::bundle::cache::BUILT_DISK),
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

/// A step's switch, stopped however the step ends.
struct SwitchGuard(Option<std::process::Child>);

impl Drop for SwitchGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            crate::run::stop_switch(child);
        }
    }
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
/// the built layer, the Administrator password (Windows) and, last, its record
/// ([`LAYER_RECORD`]), with the layer's `evaluation`.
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

/// The value of the flag `name` among `flags`, the `(name, value)` pairs of a `FROM` or `RUN`.
pub fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    pub fn layer() -> Layer {
        Layer {
            disk: PathBuf::from("/c/disk.qcow2"),
            key: "parent".into(),
            password: "p".into(),
            shell: windows::DEFAULT_SHELL
                .iter()
                .map(|s| s.to_string())
                .collect(),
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
    use super::testutil::layer;
    use super::*;
    use crate::build::parser::Cmdline;

    pub(super) fn parsed(text: &str) -> Vec<Stage> {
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
            media_registry: Err(crate::bundle::media::NO_REGISTRY.to_string()),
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
    pub(super) fn refusal(text: &str) -> String {
        let err = stages(parser::parse(text).unwrap())
            .and_then(|stages| windows::check_stage(&stages[0], Path::new("/ctx"), false))
            .unwrap_err();
        format!("{err:#}")
    }

    pub(super) const WINISO: &str = "FROM winiso:ws.iso@sha256:7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51 \
         --drivers=v.iso@sha256:7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51 AS base\n";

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

    /// A target inherits its base stage's system. Container images have no system to boot.
    #[test]
    fn a_targets_system_is_that_of_the_medium_it_starts_from() {
        let text = "FROM iso:a.iso@sha256:aa AS deb\n\
                    FROM deb AS deb-app\n\
                    FROM winiso:ws.iso@sha256:aa AS win\n\
                    FROM win AS win-app\n\
                    FROM debian:13 AS img\n\
                    FROM img AS img-app\n";
        let linux = |target: &str| target_runs_linux(text, Some(target), Path::new("/nowhere"));
        for (target, runs) in [
            ("deb", true),
            ("deb-app", true),
            ("win", false),
            ("win-app", false),
        ] {
            assert_eq!(linux(target).unwrap(), runs, "{target}");
        }
        for target in ["img", "img-app"] {
            let err = linux(target).unwrap_err().to_string();
            assert!(err.contains("builds on debian:13"), "{target}: {err}");
        }
        assert!(linux("none").is_err());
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
            provision: Some(windows::command_line(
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

    /// Linux bundles specify vk-agent and omit `admin-password`. Windows defaults to qemu-ga.
    #[test]
    fn a_linux_bundle_names_vk_agent_and_has_no_password() {
        let root = scratch("linux-bundle");
        let linux = Layer {
            key: "c".repeat(64),
            disk: root.join("disk.qcow2"),
            bios: true,
            linux: true,
            ..layer()
        };
        std::fs::write(&linux.disk, vec![0; 1 << 20]).unwrap();
        let out = root.join("out");
        write_bundle(&linux, 2, "4G", Default::default(), &out).unwrap();
        let manifest = std::fs::read(out.join("vm.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(manifest["agent"], "vk-agent");
        assert!(!out.join("admin-password").exists());
        assert!(read_layer(&out).unwrap().linux && provisioning(&out).unwrap().linux);
        let manifest: crate::uefi::Manifest = serde_json::from_value(manifest).unwrap();
        assert_eq!(manifest.agent, crate::uefi::Agent::VkAgent);
        assert!(bundle_manifest(&layer(), 2, "4G").get("agent").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A fresh directory for one test.
    pub(super) fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-winbuild-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    /// A `FROM` reaching outside the context — absolute, through `..`, or through a symlink
    /// out — is refused, for a bundle, an `iso:` or `winiso:` medium or any drivers ISO alike,
    /// and so is a bundle inside it; image references and other paths inside pass.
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
            format!("FROM iso:sub/a.iso{pin} --kernel=/k --initrd=/i\n"),
            format!("FROM iso:https://example.org/../a.iso{pin} --kernel=/k --initrd=/i\n"),
            format!(
                "FROM winiso:http://example.org/ws.iso{pin} --drivers=https://example.org/v.iso{pin} \
                 --serial-rng-drivers=https://example.org/o.iso{pin}\n"
            ),
        ] {
            check_confined(&ok, &context).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        }
        for refused in [
            "FROM ../ctx/out\n".to_string(),
            "FROM /abs/bundle\n".to_string(),
            "FROM link\n".to_string(),
            // Only media accept URLs. A base here is a path.
            "FROM https://example.org/../b\n".to_string(),
            format!("FROM winiso:/etc/passwd{pin} --drivers=v.iso{pin}\n"),
            format!("FROM winiso:ws.iso{pin} --drivers=../v.iso{pin}\n"),
            format!("FROM winiso:https://example.org/ws.iso{pin} --drivers=../v.iso{pin}\n"),
            format!(
                "FROM winiso:ws.iso{pin} --drivers=v.iso{pin} --serial-rng-drivers=../o.iso{pin}\n"
            ),
            format!("FROM debian:13\nFROM winiso:a/../../x.iso{pin} --drivers=v.iso{pin}\n"),
            format!("FROM iso:/abs/a.iso{pin} --kernel=/k --initrd=/i\n"),
            format!("FROM iso:../a.iso{pin} --kernel=/k --initrd=/i\n"),
            format!("FROM iso:link/a.iso{pin} --kernel=/k --initrd=/i\n"),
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
        let (files, has_dir) = copy_sources(&ctx, &["one.ps1".into()], None).unwrap();
        assert_eq!(files, vec![("one.ps1".to_string(), ctx.join("one.ps1"))]);
        assert!(!has_dir);
        let (files, has_dir) = copy_sources(&ctx, &["scripts".into()], None).unwrap();
        let names: Vec<&str> = files.iter().map(|(rel, _)| rel.as_str()).collect();
        assert_eq!(names, vec!["a.ps1", "link.ps1", "sub/b.ps1"]);
        assert_eq!(files[1].1, ctx.join("one.ps1"));
        assert!(has_dir);
        assert!(copy_sources(&ctx, &["missing".into()], None).is_err());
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
            copy_sources(&ctx, &sources, None).is_err()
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
            step.join(windows::EVALUATION),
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
            media_registry: Err(crate::bundle::media::NO_REGISTRY.to_string()),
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
            media: crate::bundle::media::MediaSource {
                dir: &media_dir,
                registry: Err(crate::bundle::media::NO_REGISTRY),
                approved: None,
                pipeline: None,
                downloads: &downloads,
            },
            built: HashMap::new(),
            reinstalled: Vec::new(),
            refs: &refs,
        };
        let stages = parsed("FROM ./base\nENV A=1\n");
        let built = build_stage(&mut build, &stages, 0, true).unwrap();
        assert_eq!(built.key, key);
        let read = windows::read_evaluation(&cache.join("layers").join(&built.key));
        assert_eq!(read, evaluation);
        write_bundle(&built, 2, "4G", read, &out).unwrap();
        assert_eq!(windows::bundle_evaluation(&out), evaluation);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Two services over one pulled layer read it from the directory the first was built with,
    /// though another has its path when the second is.
    #[test]
    fn a_later_build_keeps_the_chunk_directories_already_held() {
        if crate::testutil::rerun_alone(
            "bundle::build::tests::a_later_build_keeps_the_chunk_directories_already_held",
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
                media_registry: Err(crate::bundle::media::NO_REGISTRY.to_string()),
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
        assert_eq!(windows::bundle_evaluation(&bundle), evaluation);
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

    /// A captured machine's bundle provisions as the original does, but no build starts from it:
    /// one on the original's layer would lack what the machine wrote.
    #[test]
    fn a_captured_bundle_keeps_its_record_without_the_layer() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("carry");
        let (source, out, cache) = (root.join("source"), root.join("out"), root.join("cache"));
        std::fs::create_dir_all(&out).unwrap();
        // Neither a record nor a password: a bundle made by hand, or beside a stray layer.json.
        std::fs::create_dir_all(&source).unwrap();
        carry_record(&source, &out).unwrap();
        std::fs::write(source.join(LAYER_RECORD), "{}").unwrap();
        carry_record(&source, &out).unwrap();
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);

        let key = "a".repeat(64);
        let step = cache.join("layers").join(&key);
        std::fs::create_dir_all(&step).unwrap();
        std::fs::write(step.join("disk.qcow2"), vec![0; 1 << 20]).unwrap();
        std::fs::write(step.join("complete"), "").unwrap();
        let built = Layer {
            key,
            disk: step.join("disk.qcow2"),
            password: "secret".into(),
            env: vec![("A".into(), "1".into())],
            workdir: Some("C:\\app".into()),
            provision: Some("cmd /S /C setup.cmd".into()),
            ..layer()
        };
        let evaluation = crate::wineval::Evaluation {
            eval_expires: Some(1_000_000_000),
            activate_by: None,
        };
        write_bundle(&built, 2, "4G", evaluation, &source).unwrap();
        bundle_layer(&source, &cache, None, &Refs::default()).unwrap();
        carry_record(&source, &out).unwrap();

        let read = provisioning(&out).unwrap();
        assert_eq!(
            (read.provision, read.workdir),
            (built.provision, built.workdir)
        );
        assert_eq!((read.env, read.linux), (built.env, false));
        assert_eq!(windows::bundle_evaluation(&out), evaluation);
        let password = out.join("admin-password");
        assert_eq!(std::fs::read_to_string(&password).unwrap(), "secret\n");
        let mode = std::fs::metadata(&password).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A build takes the bundle for one of its own, to refuse it.
        assert!(builds_bundle("FROM out\n", &root).unwrap());
        let e = bundle_layer(&out, &cache, None, &Refs::default()).unwrap_err();
        assert!(
            format!("{e:#}").contains("no build can start from"),
            "{e:#}"
        );

        // A record this vk does not read is not carried in part.
        std::fs::write(source.join(LAYER_RECORD), r#"{"version": 2}"#).unwrap();
        assert!(carry_record(&source, &out).is_err());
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
        crate::qcow2::create_overlay(&made.join(crate::bundle::cache::BUILT_DISK), &raw).unwrap();
        let evaluation = serde_json::json!({"remaining_days": 9});
        std::fs::write(made.join(windows::EVALUATION), evaluation.to_string()).unwrap();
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
        let disk = crate::bundle::cache::layer_disk(&dir).unwrap();
        let from = refs.chunk_dirs().get(&disk).cloned().expect("held");
        let manifest = crate::qcow2::ViewManifest::read(&disk).unwrap();
        let named = vk_fs::Dir::open(manifest.cache_dir()).unwrap();
        assert!(from.same(&named).unwrap());
        assert_eq!(
            crate::bundle::cache::password(&dir).unwrap().as_deref(),
            Some("the install's")
        );
        let mode = std::fs::metadata(dir.join("admin-password"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let pulled: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(windows::EVALUATION)).unwrap())
                .unwrap();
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
            let disk = made.join(crate::bundle::cache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::bundle::cache::push(&rg, key, &disk, &Default::default(), None, meta).unwrap();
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
        assert!(layer.disk.ends_with(crate::bundle::cache::PULLED_DISK));
        let dir = cache.join("layers").join(&step);
        assert_eq!(
            crate::bundle::cache::password(&dir).unwrap().as_deref(),
            Some("one")
        );
        assert!(dir.join(windows::EVALUATION).exists());

        // A base: pulled with its record.
        let base = "2".repeat(64);
        push(&base, 3, serde_json::json!({"password": "pb"}));
        let digest = crate::bundle::cache::remote(&rg, &base).unwrap().unwrap().0;
        let mut layer = pending(&base, digest, true);
        layer.password = "pb".into();
        ensure(&mut layer, &cache, Some(&rg), &refs).unwrap();
        let settled = cache.join("winiso").join("settled").join(&base);
        assert!(settled.join("base.json").is_file());
        assert_eq!(
            layer.disk,
            crate::bundle::cache::layer_disk(&settled).unwrap()
        );
        assert_eq!(layer.password, "pb");

        // Already here, from another install, whose password the build has not been using.
        let local = "3".repeat(64);
        let here = cache.join("layers").join(&local);
        std::fs::create_dir_all(&here).unwrap();
        std::fs::write(here.join("complete"), "").unwrap();
        crate::bundle::cache::write_password(&vk_fs::Dir::open(&here).unwrap(), "this host's")
            .unwrap();
        let raw = root.join("local.raw");
        std::fs::write(&raw, vec![9u8; 4 << 20]).unwrap();
        crate::qcow2::create_overlay(&here.join(crate::bundle::cache::BUILT_DISK), &raw).unwrap();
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
            let disk = made.join(crate::bundle::cache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::bundle::cache::push(&rg, key, &disk, &Default::default(), None, meta).unwrap();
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
        assert_eq!(
            loaded.disk,
            crate::bundle::cache::layer_disk(&step).unwrap()
        );
        assert!(!loaded.disk.ends_with(crate::bundle::cache::BUILT_DISK));
        assert_eq!(loaded.password, "theirs");
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(step.join(windows::EVALUATION)).unwrap())
                .unwrap();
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

    /// A pipeline file gets the digest that the node read. A Dockerfile cannot supply this digest.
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
        // Files that only other stages name may not exist: the node does not look for them.
        assert_eq!(files(None), ["iso/b.iso"], "through the stage it builds on");
        assert_eq!(files(Some("dc")), ["iso/v.iso", "ws.iso"]);
        assert!(files(Some("local")).is_empty());
        // Pipeline files are not looked for in the build context.
        check_confined(&text, Path::new("/")).unwrap();

        let of = |text: &str| stages(parser::parse(text).unwrap()).unwrap();
        let pins = (["iso/b.iso", "iso/v.iso", "ws.iso"].iter())
            .enumerate()
            .map(|(i, path)| (path.to_string(), format!("{i}").repeat(64)))
            .collect();
        let mut pinned = of(&text);
        pin_pipeline_files(&mut pinned, 3, Some(&pins)).unwrap();
        assert_eq!(
            pinned[1].from.image, "winiso:pipeline/ws.iso",
            "a stage that the target does not build on"
        );
        for stage in [1, 2] {
            pin_pipeline_files(&mut pinned, stage, Some(&pins)).unwrap();
        }
        let install = |i: usize| match pinned[i].install(Path::new("/ctx")).unwrap() {
            Some(Install::Linux(source)) => vec![source.iso],
            Some(Install::Windows(source)) => vec![source.iso, source.drivers],
            None => panic!("stage {i} installs nothing"),
        };
        let named = |p: &crate::bundle::media::Pinned| (p.pipeline.clone(), p.sha256.clone());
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
        // With a digest, `pipeline/kept.iso` is a file of the build context.
        assert_eq!(named(&install(2)[0]), (None, pin.clone()));

        // Errors after the pinning name the file as the Dockerfile does.
        let mut bare = of("FROM iso:pipeline/ws.iso\n");
        pin_pipeline_files(&mut bare, 0, Some(&pins)).unwrap();
        let err = format!("{:#}", bare[0].install(Path::new("/ctx")).err().unwrap());
        assert!(err.contains("FROM iso:pipeline/ws.iso: "), "{err}");
        assert!(!err.contains("pipeline://"), "{err}");
    }

    #[test]
    fn a_pipeline_file_that_cannot_be_used_is_refused_without_showing_credentials() {
        let pin = "ab".repeat(32);
        let refused = |text: &str, pins| {
            let mut stages = stages(parser::parse(text).unwrap()).unwrap();
            format!(
                "{:#}",
                pin_pipeline_files(&mut stages, 0, pins).unwrap_err()
            )
        };
        let text = format!(
            "FROM winiso:https://u:pw@h/ws.iso@sha256:{pin} --drivers=pipeline/iso/v.iso\n"
        );
        let outside = refused(&text, None);
        assert!(
            outside.starts_with("pipeline/iso/v.iso is a file of a CI job's pipeline"),
            "{outside}"
        );
        assert!(!outside.contains("pw"), "{outside}");
        let unread = Default::default();
        let changed = refused(&text, Some(&unread));
        assert!(changed.contains("the Dockerfile changed"), "{changed}");
        let forged = format!("FROM iso:pipeline://iso/b.iso@sha256:{pin}\n");
        for pins in [None, Some(&unread)] {
            let forged = refused(&forged, pins);
            assert!(forged.contains("write pipeline/<path>"), "{forged}");
        }
    }
}
