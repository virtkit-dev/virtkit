//! Selective cleanup of a stopped environment, without discarding its identity.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::Args;

use super::plan::Plan;
use vk_fs::LockFile;

#[derive(Args, Default)]
pub struct Options {
    /// remove local boot images and disposable boot media (the default selection)
    #[arg(long)]
    images: bool,
    /// destroy persistent disks, overlays, editor data and managed directories in state
    #[arg(long)]
    storage: bool,
    /// select both images and storage; never includes external data or shared caches
    #[arg(long, conflicts_with_all = ["images", "storage"])]
    all: bool,
    /// show exactly what would be removed without removing anything
    #[arg(long)]
    dry_run: bool,
    /// remove the selected data without asking
    #[arg(short = 'y', long)]
    yes: bool,
}

impl Options {
    /// Selected flags in long form, each prefixed with a space for the reset hint.
    pub fn flags(&self) -> String {
        [
            (self.images, " --images"),
            (self.storage, " --storage"),
            (self.all, " --all"),
            (self.dry_run, " --dry-run"),
            (self.yes, " --yes"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, flag)| *flag)
        .collect()
    }

    /// The boot images, confirmed already: what `vk clean` resets once its own prompt is
    /// answered.
    pub fn images_confirmed() -> Options {
        Options {
            images: true,
            yes: true,
            ..Options::default()
        }
    }

    fn images(&self) -> bool {
        self.images || self.all || !self.storage
    }

    fn storage(&self) -> bool {
        self.storage || self.all
    }
}

// Named primary and service boot media. Shared cache tiers are not walked.
const MEDIA: &[&str] = &[
    "root.qcow2",
    "root.qcow2.json",
    "root.ext4",
    "root.ext4.json",
    "overlay.qcow2",
    "image.ext4",
    "image.ext4.json",
    "initramfs.cpio",
    "vmlinuz",
];
const STORAGE_DIRS: &[&str] = &["roots", "overlays", "volumes", "editor"];

/// Estimated disk usage by category for the `vk delete` preview.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Breakdown {
    /// fixed storage directories and recorded backings under the state dir
    pub storage: u64,
    /// the storage's paths, relative to the state dir
    pub storage_names: Vec<String>,
    /// boot images and media in the environment and its services
    pub images: u64,
    /// entries named like build scratch directories or staged exports
    pub unfinished: u64,
    /// everything else: keys, logs, config, sockets
    pub other: u64,
    /// whether `dev.json` exists as a file
    pub booted: bool,
}

/// Estimate disk usage under `dir`. As in `prune NAME`, recorded backings supplement
/// the fixed storage directories when the last boot's identity is readable.
pub fn breakdown(dir: &Path) -> Breakdown {
    use crate::usage::allocated_bytes_at;
    let env = env_of_state(dir);
    let mut storage: Vec<PathBuf> = STORAGE_DIRS.iter().map(PathBuf::from).collect();
    for backing in env.backings.iter().flatten() {
        if let Ok(relative) = backing.strip_prefix(dir) {
            storage.push(relative.to_path_buf());
        }
    }
    storage.sort();
    storage.dedup();
    // A path inside another is counted with it.
    let outer: Vec<&PathBuf> = storage
        .iter()
        .filter(|s| !storage.iter().any(|o| o != *s && s.starts_with(o)))
        .filter(|s| dir.join(s).exists())
        .collect();
    let mut b = Breakdown {
        booted: dir.join("dev.json").is_file(),
        ..Breakdown::default()
    };
    for s in &outer {
        b.storage = b.storage.saturating_add(allocated_bytes_at(&dir.join(s)));
        b.storage_names.push(s.display().to_string());
    }
    let mut scopes = vec![(PathBuf::new(), None)];
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if let Some(service) = name.as_bytes().strip_prefix(b"svc-")
            && entry.file_type().is_ok_and(|t| t.is_dir())
            && !outer.iter().any(|s| Path::new(&name).starts_with(s))
        {
            scopes.push((PathBuf::from(&name), Some(service.to_vec())));
        }
    }
    for (scope, service) in &scopes {
        let mut media: Vec<std::ffi::OsString> = MEDIA.iter().map(Into::into).collect();
        if let Some(service) = service {
            let mut overlay = service.clone();
            overlay.extend_from_slice(b"-overlay.qcow2");
            media.push(OsStr::from_bytes(&overlay).to_os_string());
            let kept = crate::uefi::machine_state(&dir.join(scope));
            for name in &kept {
                b.storage = b
                    .storage
                    .saturating_add(allocated_bytes_at(&dir.join(scope).join(name)));
            }
            if !kept.is_empty() {
                b.storage_names.push(scope.display().to_string());
            }
        }
        for name in &media {
            let path = scope.join(name);
            if !outer.iter().any(|s| path.starts_with(s)) {
                b.images = b.images.saturating_add(allocated_bytes_at(&dir.join(path)));
            }
        }
        for entry in std::fs::read_dir(dir.join(scope))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name();
            let name = name.as_bytes();
            if name.starts_with(crate::build::SCRATCH_PREFIX.as_bytes()) || name.ends_with(b".tmp")
            {
                b.unfinished = b
                    .unfinished
                    .saturating_add(allocated_bytes_at(&entry.path()));
            }
        }
    }
    let grouped = b
        .storage
        .saturating_add(b.images)
        .saturating_add(b.unfinished);
    b.other = allocated_bytes_at(dir).saturating_sub(grouped);
    b
}

/// A selected name relative to a held parent descriptor. Never follow a symlink in
/// a selected path; links *inside* a removed directory are unlinked, not traversed.
struct Target {
    parent: File,
    relative: PathBuf,
    metadata: Metadata,
    category: &'static str,
}

impl Target {
    fn path(&self) -> Result<PathBuf> {
        let name = self.relative.file_name().context("empty prune target")?;
        Ok(fd_path(&self.parent).join(name))
    }

    fn unchanged(&self) -> Result<()> {
        let now = std::fs::symlink_metadata(self.path()?)?;
        ensure!(
            (now.dev(), now.ino(), now.mode())
                == (
                    self.metadata.dev(),
                    self.metadata.ino(),
                    self.metadata.mode()
                ),
            "{} changed while pruning; nothing further was removed",
            self.relative.display()
        );
        Ok(())
    }

    fn remove(&self) -> Result<()> {
        self.unchanged()?;
        let path = self.path()?;
        if self.metadata.is_dir() {
            std::fs::remove_dir_all(path)?;
        } else {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
}

/// Bare `vk dev reset` uses the current plan. A named reset and `vk reset` use `dev.json`.
struct Env {
    state_dir: PathBuf,
    /// only labels the preview
    environment: String,
    /// the `(dev, inode)` the state dir must still have under its lock, when the caller picked
    /// it by that: a dir made at the path since is refused
    id: Option<(u64, u64)>,
    /// the declared durable and managed backings, absolute. `None` means they were not
    /// recorded — a `dev.json` older than the field, or a state directory with none — and
    /// prune then removes only its fixed-name storage and says the rest could not be found.
    backings: Option<Vec<PathBuf>>,
}

struct Selection {
    targets: Vec<Target>,
    external: Vec<PathBuf>,
    /// storage was asked for but the declared backings were not recorded, so a loose disk
    /// backing sitting in the state directory could not be told from an unrelated file and
    /// was left alone
    warn_incomplete: bool,
    // Keep the root and service directory locks through preview, confirmation and removal.
    _locks: Vec<LockFile>,
    /// The root's `run::HOLD_LOCK`, held exclusive as long as the locks.
    _hold: Option<LockFile>,
}

impl Selection {
    /// The state dir itself, which the selection locks last.
    fn root_dir(&self) -> Result<&File> {
        let root = self._locks.last().context("no state directory selected")?;
        Ok(root)
    }

    /// Reject a live VM anywhere under the state root. Skip directories locked by
    /// this selection because those locks make stale registrations look live.
    fn none_started(&self, live: &[crate::vms::VmEntry]) -> Result<()> {
        let held: Vec<PathBuf> = (self._locks.iter())
            .map(|dir| std::fs::canonicalize(fd_path(dir)))
            .collect::<std::io::Result<_>>()
            .context("resolving the environment's state directories")?;
        // Nothing is selected from a state dir that does not exist.
        let Some(root) = held.last() else {
            return Ok(());
        };
        let started = (live.iter())
            .map(|vm| crate::vms::canonical(&vm.state_dir))
            .any(|dir| dir.starts_with(root) && !held.contains(&dir));
        ensure!(
            !started,
            "no selected files were removed. A VM has started inside the environment's state directory. Stop it first."
        );
        Ok(())
    }
}

/// A descriptor of its own on the dir `dir` holds open: the same inode, through the descriptor's
/// magic link, which outlives `dir` and the lock on it.
fn reopen(dir: &File) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(fd_path(dir))
}

fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn open_dir(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn lock(dir: &File) -> Result<()> {
    // SAFETY: the descriptor is owned by `dir` and remains open for the lock's lifetime.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("environment is in use; `vk dev stop` first, or wait for its boot to finish");
    }
    Ok(())
}

fn select_target(root: &File, relative: &Path, category: &'static str) -> Result<Option<Target>> {
    ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "invalid prune path {}",
        relative.display()
    );
    let mut parent = root.try_clone()?;
    if let Some(ancestors) = relative.parent() {
        for name in ancestors.components() {
            parent = match open_dir(&fd_path(&parent).join(name)) {
                Ok(dir) => dir,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(e).context("prune path contains a symlink or unreadable directory");
                }
            };
        }
    }
    let name = relative.file_name().context("empty prune target")?;
    let metadata = match std::fs::symlink_metadata(fd_path(&parent).join(name)) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        metadata.is_file() || (category == "storage" && metadata.is_dir()),
        "{} is a symlink or an unexpected file type; left alone",
        relative.display()
    );
    Ok(Some(Target {
        parent,
        relative: relative.to_path_buf(),
        metadata,
        category,
    }))
}

/// Select prune targets. Refuse if `live` contains a VM whose state directory is at or
/// below the environment root.
fn select(env: &Env, opts: &Options, live: &[crate::vms::VmEntry]) -> Result<Selection> {
    let root = match open_dir(&env.state_dir) {
        Ok(dir) => LockFile::new(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Selection {
                targets: Vec::new(),
                external: Vec::new(),
                warn_incomplete: false,
                _locks: Vec::new(),
                _hold: None,
            });
        }
        Err(e) => return Err(e).context("opening environment state for pruning"),
    };
    // Read liveness before locking the environment root and service state directories.
    // Each lock excludes starts in that state directory and makes its registration look live.
    lock(&root)?;
    if let Some(id) = env.id {
        let now = root
            .metadata()
            .context("inspecting the environment's state")?;
        ensure!(
            (now.dev(), now.ino()) == id,
            "{} is not the directory it was when it was picked — run the command again",
            env.state_dir.display()
        );
    }
    // Runs on it and below it hold its hold lock shared: none runs while this is held. A dry
    // run creates no hold lock; a missing one has no holder.
    let hold = match opts.dry_run {
        true => crate::run::hold_if_made(root.as_fd(), &env.state_dir),
        false => crate::run::hold_dir_for_removal(&env.state_dir, root.as_fd(), None),
    }
    .context("environment is in use by a VM run on its state directory or below it")?;
    let canonical = std::fs::canonicalize(fd_path(&root))?;
    ensure!(
        !live
            .iter()
            .any(|vm| { crate::vms::canonical(&vm.state_dir).starts_with(&canonical) }),
        "environment or one of its services is running; `vk dev stop` first"
    );

    let mut storage: Vec<PathBuf> = STORAGE_DIRS.iter().map(PathBuf::from).collect();
    let mut external = Vec::new();
    for backing in env.backings.iter().flatten() {
        // Do not canonicalize a backing through symlinks: even a link to somewhere
        // inside state is not a path this operation owns. Traversal below refuses it.
        match backing
            .strip_prefix(&env.state_dir)
            .or_else(|_| backing.strip_prefix(&canonical))
        {
            Ok(relative) => {
                let first = relative
                    .components()
                    .next()
                    .context("storage names the state directory")?;
                let first = first.as_os_str();
                ensure!(
                    !super::plan::RESERVED_STATE_ENTRIES
                        .iter()
                        .chain(super::plan::DEV_CONTROL_ENTRIES)
                        .any(|n| first.as_bytes().eq_ignore_ascii_case(n.as_bytes()))
                        || STORAGE_DIRS.iter().any(|n| first == OsStr::new(n)),
                    "storage {} overlaps environment identity or control data; left alone",
                    backing.display()
                );
                storage.push(relative.to_path_buf());
            }
            Err(_) => external.push(backing.clone()),
        }
    }
    // Without recorded backings, a loose disk is indistinguishable from an unrelated file.
    // It may collide with fixed storage or a boot-media name at the state root. Every prune
    // selects storage or images, so warn in the preview before removal, even without --storage.
    let warn_incomplete = env.backings.is_none();
    let mut candidates = BTreeMap::new();
    if opts.storage() {
        for path in &storage {
            candidates.insert(path.clone(), "storage");
        }
    }
    let mut locks = Vec::new();
    let mut media: Vec<PathBuf> = MEDIA.iter().map(PathBuf::from).collect();
    for entry in std::fs::read_dir(fd_path(&root))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(service) = name.as_bytes().strip_prefix(b"svc-") else {
            continue;
        };
        // A managed mount or declared disk may use this prefix too.
        if storage.iter().any(|s| Path::new(&name).starts_with(s)) {
            continue;
        }
        let dir = open_dir(&fd_path(&root).join(&name))
            .map(LockFile::new)
            .with_context(|| format!("opening service directory {}", name.display()))?;
        lock(&dir)?;
        for file in MEDIA {
            media.push(PathBuf::from(&name).join(file));
        }
        let mut overlay = service.to_vec();
        overlay.extend_from_slice(b"-overlay.qcow2");
        media.push(PathBuf::from(&name).join(OsStr::from_bytes(&overlay)));
        if opts.storage() {
            for file in crate::uefi::machine_state(&fd_path(&dir)) {
                candidates.insert(PathBuf::from(&name).join(file), "storage");
            }
        }
        locks.push(dir);
    }
    if opts.images() {
        for path in media {
            // A declared durable backing may happen to use a boot-media filename.
            if !storage
                .iter()
                .any(|s| path.starts_with(s) || s.starts_with(&path))
            {
                candidates.insert(path, "images");
            }
        }
    }
    let mut targets: Vec<Target> = Vec::new();
    for (path, category) in candidates {
        if targets.iter().any(|t| path.starts_with(&t.relative)) {
            continue;
        }
        if let Some(target) = select_target(&root, &path, category)
            .with_context(|| format!("selecting {}", env.state_dir.join(&path).display()))?
        {
            targets.push(target);
        }
    }
    // Recreating the same image does not change its generation digest. Invalidate
    // create explicitly, before any data is removed, including on partial failure.
    if !targets.is_empty()
        && let Some(stamp) = select_target(&root, Path::new("lifecycle/create"), "hook stamp")?
    {
        targets.insert(0, stamp);
    }
    locks.push(root);
    external.sort();
    external.dedup();
    Ok(Selection {
        targets,
        external,
        warn_incomplete,
        _locks: locks,
        _hold: hold,
    })
}

impl Selection {
    fn preview(&self, env: &Env) -> String {
        let mut out = format!(
            "environment {} ({})\n",
            env.environment,
            env.state_dir.display()
        );
        for target in &self.targets {
            out.push_str(&format!(
                "  remove [{}] {}\n",
                target.category,
                env.state_dir.join(&target.relative).display()
            ));
        }
        for path in &self.external {
            out.push_str(&format!("  keep [external storage] {}\n", path.display()));
        }
        if self.targets.iter().any(|t| t.category == "storage") {
            out.push_str("selected persistent storage contents will be lost\n");
        }
        if self.warn_incomplete {
            out.push_str(
                "note: this environment's declared storage was not recorded (booted by an \
                 older vk); any disk backing left loose in the state directory cannot be \
                 identified — run `vk dev reset` from its workspace, or boot it once to \
                 record it\n",
            );
        }
        out.push_str("shared image/build caches, environment identity and SSH keys are kept\n");
        out
    }

    fn remove(&self, env: &Env) -> Result<String> {
        // Validate the whole selection before deleting the first item.
        for target in &self.targets {
            target.unchanged()?;
        }
        let mut report = String::new();
        for target in &self.targets {
            target.remove().with_context(|| {
                format!(
                    "{report}could not finish removing {}; pruning may be partial",
                    env.state_dir.join(&target.relative).display()
                )
            })?;
            report.push_str(&format!(
                "removed {}\n",
                env.state_dir.join(&target.relative).display()
            ));
        }
        Ok(report)
    }
}

/// Inputs for workspace-local `vk dev reset`, with a fresh inventory of declared backings.
fn env_of_plan(plan: &Plan) -> Result<Env> {
    let backings = super::storage::inventory(plan, false)?
        .into_iter()
        .map(|i| i.backing)
        .collect();
    Ok(Env {
        state_dir: plan.state_dir.clone(),
        environment: plan.environment.clone(),
        id: None,
        backings: Some(backings),
    })
}

/// Read the boot's declared backings and label from `dev.json` for `vk dev reset NAME`,
/// without resolving a config. Missing or unreadable `dev.json` (an ephemeral run or
/// older vk state) leaves no recorded backings; prune falls back to fixed-name storage.
fn env_of_state(dir: &Path) -> Env {
    let identity = std::fs::read(dir.join("dev.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<super::Identity>(&b).ok());
    let environment = identity
        .as_ref()
        .and_then(|i| i.manifest.get("environment").and_then(|v| v.as_str()))
        .map(str::to_string)
        .unwrap_or_else(|| dir.file_name().unwrap_or_default().to_string_lossy().into());
    Env {
        state_dir: dir.to_path_buf(),
        environment,
        id: None,
        backings: identity.and_then(|i| i.storage_backings),
    }
}

pub fn run(plan: &Plan, opts: &Options) -> Result<String> {
    run_env(&env_of_plan(plan)?, opts, default_confirm)
}

/// Prune the state directory already resolved and checked, by `vk reset` or by
/// `vk dev reset NAME`, from what it recorded at its last boot; with `at`, only while the dir
/// has that `(dev, inode)`.
pub fn run_in(dir: &Path, at: Option<(u64, u64)>, opts: &Options) -> Result<String> {
    let env = Env {
        id: at,
        ..env_of_state(dir)
    };
    run_env(&env, opts, default_confirm)
}

/// What [`reclaim_images`] did with an environment's boot images.
#[derive(Debug, PartialEq, Eq)]
pub enum Reclaimed {
    /// Removed, or on a dry run would remove, these many files holding these many bytes.
    Images { files: u64, bytes: u64 },
    /// Left: its declared storage was never recorded, so a disk backing that took a boot-media
    /// name could not be told from one.
    Unrecorded,
    /// Left: its config has a `hooks.create`, which the next boot would run again on its
    /// persistent storage.
    CreateHook,
    /// Left: a run held it within the window after all, by its stamp read under its locks.
    Recent,
}

/// `<state-dir>/.virtkit-reclaimed`: left by [`reclaim_images`] for the next boot to say why it
/// rebuilds and runs `hooks.create` again.
pub const RECLAIMED: &str = ".virtkit-reclaimed";

/// What [`reclaim_images`] renames an image to under the environment's locks, to unlink once
/// it has let them go, so it holds them for renames only, not for the unlink of a disk image
/// gigabytes long. One a reclaim cut short left is unlinked by the next.
const TRASH: &str = ".virtkit-trash-";

/// Whether the plan `manifest` recorded declares a `hooks.create`. An older record that does not
/// say counts as one that does.
fn has_create_hook(manifest: &serde_json::Value) -> bool {
    manifest
        .get("hooks")
        .is_none_or(|hooks| hooks.get("create").is_some_and(|c| !c.is_null()))
}

/// Remove the boot images of the stopped environment whose state is `dir`, without asking: the
/// selection `vk dev reset NAME --images` previews, with the same locks and initial VM check,
/// with `hooks.create` invalidated the same way. For `vk gc`, once no run has held the dir for
/// `idle` — read again under its locks, so a run that took it since the caller looked keeps it.
/// An environment whose storage was never recorded is left, and one whose config has a
/// `hooks.create` unless `with_create_hook`. Fails, removing nothing, on one in use.
pub fn reclaim_images(
    dir: &Path,
    idle: std::time::Duration,
    with_create_hook: bool,
    dry_run: bool,
) -> Result<Reclaimed> {
    let identity = std::fs::read(dir.join("dev.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<super::Identity>(&b).ok());
    let env = env_of_state(dir);
    if env.backings.is_none() {
        return Ok(Reclaimed::Unrecorded);
    }
    if !with_create_hook && identity.is_none_or(|i| has_create_hook(&i.manifest)) {
        return Ok(Reclaimed::CreateHook);
    }
    let opts = Options {
        images: true,
        dry_run,
        ..Options::default()
    };
    // Preserve stale registrations during a dry run.
    let live = if dry_run {
        crate::vms::registered().0
    } else {
        crate::vms::running()
    };
    let selected = select(&env, &opts, &live)?;
    let now = std::time::SystemTime::now();
    let quiet = crate::run::last_active(dir)
        .is_some_and(|t| now.duration_since(t).unwrap_or_default() >= idle);
    if !quiet {
        return Ok(Reclaimed::Recent);
    }
    let images: Vec<&Target> = selected
        .targets
        .iter()
        .filter(|t| t.category == "images")
        .collect();
    let files = u64::try_from(images.len()).unwrap_or(u64::MAX);
    let bytes = images.iter().fold(0u64, |total, t| {
        total.saturating_add(t.metadata.blocks().saturating_mul(512))
    });
    let trash = leftover_trash(&selected)?;
    let leftover_bytes = trash.iter().fold(0u64, |t, (_, _, b)| t.saturating_add(*b));
    let (files, bytes) = (
        files + trash.len() as u64,
        bytes.saturating_add(leftover_bytes),
    );
    if dry_run || files == 0 {
        return Ok(Reclaimed::Images { files, bytes });
    }
    // Said while the locks are held, so a boot that finds them held waits out the renames.
    let _holder = crate::run::GcHolder::mark(selected.root_dir()?);
    let mut trash: Vec<(std::rc::Rc<File>, std::ffi::OsString)> = trash
        .into_iter()
        .map(|(dir, name, _)| (dir, name))
        .collect();
    for target in &selected.targets {
        target.unchanged()?;
    }
    let mut dirs: Vec<(PathBuf, std::rc::Rc<File>)> = Vec::new();
    for target in &selected.targets {
        let path = target.path()?;
        if target.category != "images" {
            // The create stamp, first: the next boot runs the hook again even if the rest fails.
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            continue;
        }
        let name = target.relative.file_name().context("empty prune target")?;
        let mut away = std::ffi::OsString::from(format!("{TRASH}{}-", std::process::id()));
        away.push(name);
        let parent = fd_path(&target.parent);
        std::fs::rename(&path, parent.join(&away)).with_context(|| {
            format!(
                "removing {}",
                env.state_dir.join(&target.relative).display()
            )
        })?;
        // A directory descriptor of its own, which outlives the selection's locks.
        let key = target
            .relative
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let dir = match dirs.iter().find(|(k, _)| *k == key) {
            Some((_, d)) => d.clone(),
            None => {
                let d = std::rc::Rc::new(reopen(&target.parent)?);
                dirs.push((key, d.clone()));
                d
            }
        };
        trash.push((dir, away));
    }
    // Best-effort, and never through a link: the note is all it carries.
    let _ = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(RECLAIMED));
    drop(_holder);
    drop(selected);
    for (dir, name) in trash {
        if let Ok(name) = std::ffi::CString::new(name.as_bytes()) {
            // SAFETY: the descriptor is open and the name NUL-terminated.
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
    Ok(Reclaimed::Images { files, bytes })
}

/// The images an earlier reclaim renamed away and did not get to unlink — `.virtkit-trash-<pid>-`
/// before a boot media name, or a service's overlay name — in the state dir and the service
/// dirs the selection holds: each with a descriptor of its own on its dir, its name, and the
/// space it holds.
#[allow(clippy::type_complexity)]
fn leftover_trash(
    selected: &Selection,
) -> Result<Vec<(std::rc::Rc<File>, std::ffi::OsString, u64)>> {
    let mut out = Vec::new();
    for dir in &selected._locks {
        let at = fd_path(dir);
        let overlay = at
            .canonicalize()
            .ok()
            .and_then(|p| Some(p.file_name()?.as_bytes().strip_prefix(b"svc-")?.to_vec()))
            .map(|svc| [svc.as_slice(), b"-overlay.qcow2"].concat());
        let mut own: Option<std::rc::Rc<File>> = None;
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(rest) = name.as_bytes().strip_prefix(TRASH.as_bytes()) else {
                continue;
            };
            let Some(dash) = rest.iter().position(|&b| b == b'-') else {
                continue;
            };
            let (pid, media) = (&rest[..dash], &rest[dash + 1..]);
            let named =
                MEDIA.iter().any(|m| m.as_bytes() == media) || overlay.as_deref() == Some(media);
            let meta = entry.metadata();
            if pid.is_empty()
                || !pid.iter().all(u8::is_ascii_digit)
                || !named
                || !meta.as_ref().is_ok_and(Metadata::is_file)
            {
                continue;
            }
            let held = meta.map_or(0, |m| m.blocks().saturating_mul(512));
            let dir = match &own {
                Some(d) => d.clone(),
                None => own.insert(std::rc::Rc::new(reopen(dir)?)).clone(),
            };
            out.push((dir, name, held));
        }
    }
    Ok(out)
}

fn default_confirm() -> Result<bool> {
    ensure!(
        super::on_terminal(),
        "nothing was removed: use --yes to confirm, or --dry-run to preview"
    );
    super::ask_on_terminal("remove the selected data?")
}

fn run_env(env: &Env, opts: &Options, confirm: impl FnOnce() -> Result<bool>) -> Result<String> {
    // Preserve stale registrations until removal is confirmed.
    let selected = select(env, opts, &crate::vms::registered().0)?;
    let preview = selected.preview(env);
    if selected.targets.is_empty() {
        return Ok(format!("{preview}nothing to remove\n"));
    }
    if opts.dry_run {
        return Ok(format!("{preview}dry run: nothing was removed\n"));
    }
    eprint!("{preview}");
    if !opts.yes && !confirm()? {
        bail!("nothing was removed");
    }
    // Stale registrations go with a confirmed prune only. Before the removal, for those on a
    // directory it takes, which could not be locked after; and once the selection's locks
    // are released, which make this environment's own look live.
    let live = crate::vms::running();
    // A VM can start with its own nested state directory while confirmation is pending.
    selected.none_started(&live)?;
    let report = selected.remove(env);
    drop(selected);
    crate::vms::running();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// What a prune says when it finds a state directory's lock held.
    const IN_USE: &str = "environment is in use";

    /// A compose machine's disks and identity are storage: a reset of the images keeps them.
    #[test]
    fn a_compose_machine_is_persistent_storage() {
        let f = fixture("machine");
        let svc = f.plan.state_dir.join("svc-desktop");
        std::fs::create_dir_all(&svc).unwrap();
        let kept = ["disk0.qcow2", crate::uefi::UEFI_VARS, crate::uefi::MACHINE];
        for name in kept {
            std::fs::write(svc.join(name), [1; 4096]).unwrap();
        }
        let before = breakdown(&f.plan.state_dir);
        assert!(before.storage_names.contains(&"svc-desktop".to_string()));
        let reset = |storage: bool| {
            let opts = Options {
                storage,
                images: !storage,
                ..Options::default()
            };
            run_env(&env(&f.plan), &opts, || Ok(true)).unwrap()
        };
        reset(false);
        assert!(kept.iter().all(|name| svc.join(name).exists()));
        reset(true);
        assert!(!kept.iter().any(|name| svc.join(name).exists()));
    }

    #[test]
    fn flags_repeat_what_was_given() {
        assert_eq!(Options::default().flags(), "");
        let o = Options {
            storage: true,
            dry_run: true,
            ..Options::default()
        };
        assert_eq!(o.flags(), " --storage --dry-run");
    }

    struct Fixture {
        _env: std::sync::MutexGuard<'static, ()>,
        /// Keep registry cleanup inside the fixture.
        _registry: crate::vms::ThreadRegistry,
        dir: PathBuf,
        plan: Plan,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Test scratch only; failure to clean it must not hide an assertion failure.
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn env(plan: &Plan) -> Env {
        env_of_plan(plan).unwrap()
    }

    fn fixture(name: &str) -> Fixture {
        let guard = super::super::testutil::env_guard();
        let dir = crate::testtmp::root().join(format!("prune-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let registry = crate::vms::ThreadRegistry::set(&dir.join("vms"));
        let mut plan = super::super::testutil::plan_in(&dir);
        std::fs::create_dir_all(&plan.workspace).unwrap();
        std::fs::write(plan.workspace.join("compose.yaml"), "services:\n  devcontainer:\n    image: test\n    x-virtkit:\n      persist_root: true\n    volumes:\n      - ${VK_STATE_DIR}/data.qcow2:/data:disk\n      - ${VK_WORKSPACE}/external.qcow2:/external:disk\n      - media:/media\nvolumes:\n  media:\n    name: media\n").unwrap();
        plan.managed_dirs = vec![
            plan.state_dir.join("cache"),
            plan.state_dir.join("cache/nested"),
        ];
        for name in [
            "root.qcow2",
            "root.qcow2.json",
            "overlay.qcow2",
            "initramfs.cpio",
            "svc-db/db-overlay.qcow2",
            "svc-db/initramfs.cpio",
            "svc-db/console.log",
            "roots/devcontainer.qcow2",
            "roots/devcontainer.qcow2.baseid",
            "roots/old-service.qcow2",
            "overlays/old-service/upper.qcow2",
            "volumes/pgdata.qcow2",
            "editor/vscode-server/data",
            "cache/nested/data",
            "cache/.vk-generation",
            "data.qcow2",
            "id_ed25519",
            "dev.json",
            "endpoints.json",
            "lifecycle/create",
            "lifecycle/other",
            "console.log",
            "unrelated/data",
        ] {
            let path = plan.state_dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"keep or remove").unwrap();
        }
        std::fs::write(plan.workspace.join("external.qcow2"), b"external").unwrap();
        Fixture {
            _env: guard,
            _registry: registry,
            dir,
            plan,
        }
    }

    /// A run on a dir below the environment's holds its hold lock shared: reset takes nothing
    /// while it does, `--storage` included.
    #[test]
    fn a_run_below_the_state_dir_keeps_its_storage() {
        let f = fixture("nested-run");
        let dir = &f.plan.state_dir;
        let nested = (File::options().write(true).create(true).truncate(false))
            .open(dir.join(crate::run::HOLD_LOCK))
            .unwrap();
        nested.try_lock_shared().unwrap();
        let opts = Options {
            all: true,
            yes: true,
            ..Default::default()
        };
        let e = run(&f.plan, &opts).unwrap_err();
        assert!(format!("{e:#}").contains(IN_USE), "{e:#}");
        assert!(dir.join("roots/devcontainer.qcow2").exists());
        // Unlock before closing. A sibling test's child can hold the lock
        // via the inherited descriptor between fork and exec.
        nested.unlock().unwrap();
        drop(nested);
        run(&f.plan, &opts).unwrap();
        assert!(!dir.join("roots/devcontainer.qcow2").exists());
    }

    /// A dir made at the path since the caller picked it loses nothing.
    #[test]
    fn a_replaced_state_dir_is_refused() {
        let f = fixture("replaced");
        let dir = &f.plan.state_dir;
        let m = std::fs::metadata(dir).unwrap();
        let opts = Options::images_confirmed();
        let other = (m.dev(), m.ino().wrapping_add(1));
        let e = run_in(dir, Some(other), &opts).unwrap_err();
        assert!(
            format!("{e:#}").contains("is not the directory it was"),
            "{e:#}"
        );
        assert!(dir.join("root.qcow2").exists());
        run_in(dir, Some((m.dev(), m.ino())), &opts).unwrap();
        assert!(!dir.join("root.qcow2").exists());
    }

    #[test]
    fn default_removes_only_boot_media_and_rearms_the_create_hook() {
        let f = fixture("default");
        let opts = Options {
            yes: true,
            ..Default::default()
        };
        let report = run(&f.plan, &opts).unwrap();
        assert!(report.contains("root.qcow2"));
        for name in [
            "root.qcow2",
            "root.qcow2.json",
            "svc-db/db-overlay.qcow2",
            "lifecycle/create",
        ] {
            assert!(!f.plan.state_dir.join(name).exists(), "{name}");
        }
        for name in [
            "roots/devcontainer.qcow2",
            "overlays/old-service/upper.qcow2",
            "cache/nested/data",
            "editor/vscode-server/data",
            "data.qcow2",
            "id_ed25519",
            "dev.json",
            "endpoints.json",
            "svc-db/console.log",
            "lifecycle/other",
            "unrelated/data",
        ] {
            assert!(f.plan.state_dir.join(name).exists(), "{name}");
        }
        // Again right after the run above released its locks.
        let again = run(&f.plan, &opts).unwrap();
        assert!(again.contains("nothing to remove"));
    }

    #[test]
    fn storage_removes_backings_and_sidecars_but_keeps_images_and_external_data() {
        let f = fixture("storage");
        let e = env(&f.plan);
        let selected = select(
            &e,
            &Options {
                storage: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        let preview = selected.preview(&e);
        assert!(preview.contains("external.qcow2"), "{preview}");
        // A host volume is other projects' too.
        let kept = preview
            .lines()
            .any(|l| l.contains("keep [external storage]") && l.ends_with("volumes/media.qcow2"));
        assert!(kept, "{preview}");
        selected.remove(&e).unwrap();
        for name in [
            "roots",
            "overlays",
            "volumes",
            "editor",
            "cache",
            "data.qcow2",
            "lifecycle/create",
        ] {
            assert!(!f.plan.state_dir.join(name).exists(), "{name}");
        }
        assert!(f.plan.state_dir.join("root.qcow2").exists());
        assert!(f.plan.workspace.join("external.qcow2").exists());
        assert!(f.plan.state_dir.join("dev.json").exists());
        drop(selected);
        super::super::boot::ensure_state_dir(&f.plan).unwrap();
        assert_ne!(
            std::fs::read(f.plan.state_dir.join("cache/.vk-generation")).unwrap(),
            b"keep or remove"
        );
        assert!(!f.plan.state_dir.join("lifecycle/create").exists());
    }

    #[test]
    fn storage_under_a_symlinked_state_base_is_still_local() {
        let mut f = fixture("state-alias");
        let alias = f.dir.join("alias");
        symlink(&f.dir, &alias).unwrap();
        f.plan.state_dir = alias.join("state");
        let e = env(&f.plan);
        let selected = select(
            &e,
            &Options {
                storage: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        let local: Vec<_> = selected
            .external
            .iter()
            .filter(|p| p.starts_with(&f.dir))
            .collect();
        assert_eq!(local, [&f.plan.workspace.join("external.qcow2")]);
        selected.remove(&e).unwrap();
        assert!(!f.plan.state_dir.join("data.qcow2").exists());
        assert!(!f.plan.state_dir.join("cache").exists());
        assert!(f.plan.state_dir.join("dev.json").exists());
        assert!(f.plan.workspace.join("external.qcow2").exists());
    }

    #[test]
    fn all_combines_selections_but_never_selects_the_state_directory() {
        let f = fixture("all");
        run(
            &f.plan,
            &Options {
                all: true,
                yes: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!f.plan.state_dir.join("root.qcow2").exists());
        assert!(!f.plan.state_dir.join("roots").exists());
        assert!(f.plan.state_dir.join("id_ed25519").exists());
        assert!(f.plan.workspace.join("external.qcow2").exists());
    }

    #[test]
    fn recorded_backings_let_a_loose_disk_be_pruned_by_name() {
        // What `env_of_state` reconstructs for a NAME: the state directory and the backings a
        // boot recorded in `dev.json` — no config, no compose file re-read.
        let f = fixture("byname");
        let recorded = Env {
            state_dir: f.plan.state_dir.clone(),
            environment: "dev".into(),
            id: None,
            backings: Some(vec![
                f.plan.state_dir.join("data.qcow2"),
                f.plan.workspace.join("external.qcow2"),
            ]),
        };
        run_env(
            &recorded,
            &Options {
                all: true,
                yes: true,
                ..Default::default()
            },
            || panic!("--yes must not ask"),
        )
        .unwrap();
        assert!(!f.plan.state_dir.join("data.qcow2").exists()); // the recorded loose disk
        assert!(!f.plan.state_dir.join("root.qcow2").exists()); // images
        assert!(!f.plan.state_dir.join("roots").exists()); // fixed storage
        assert!(f.plan.workspace.join("external.qcow2").exists()); // external, kept
        assert!(f.plan.state_dir.join("id_ed25519").exists()); // identity, kept
    }

    #[test]
    fn unrecorded_backings_keep_a_loose_disk_and_warn() {
        // A `dev.json` older than the recorded field: prune still clears images and its
        // fixed-name storage, but cannot identify the loose disk, and says so.
        let f = fixture("legacy");
        let legacy = Env {
            state_dir: f.plan.state_dir.clone(),
            environment: "dev".into(),
            id: None,
            backings: None,
        };
        let report = run_env(
            &legacy,
            &Options {
                all: true,
                dry_run: true,
                ..Default::default()
            },
            || panic!("dry run must not ask"),
        )
        .unwrap();
        assert!(report.contains("declared storage was not recorded"));
        let opts = Options {
            all: true,
            yes: true,
            ..Default::default()
        };
        run_env(&legacy, &opts, || panic!("--yes must not ask")).unwrap();
        assert!(f.plan.state_dir.join("data.qcow2").exists()); // loose disk unidentified, kept
        assert!(!f.plan.state_dir.join("root.qcow2").exists()); // images gone
        assert!(!f.plan.state_dir.join("roots").exists()); // fixed storage gone
    }

    /// Register `dir` in the fixture's registry. Its record is stale unless `dir` is locked.
    fn registration(dir: &Path) -> PathBuf {
        let registry = crate::vms::registry_dir().unwrap();
        std::fs::create_dir_all(&registry).unwrap();
        let dir = crate::vms::canonical(dir);
        let record = registry.join(format!("{}.json", crate::vms::slug(&dir)));
        let entry = serde_json::json!({
            "state_dir": dir,
            "pid": std::process::id(),
            "label": "test",
            "exec_addr": "unused",
            "created_secs": 0
        });
        std::fs::write(&record, serde_json::to_vec(&entry).unwrap()).unwrap();
        record
    }

    #[test]
    fn dry_run_overrides_yes_and_refusal_preserves_everything() {
        let f = fixture("consent");
        let opts = Options {
            all: true,
            yes: true,
            dry_run: true,
            ..Default::default()
        };
        let e = env(&f.plan);
        // Simulate killed VMs with unlocked state directories, one inside the selected storage.
        let records = [f.dir.join("other-vm"), f.plan.state_dir.join("editor/vm")].map(|dir| {
            std::fs::create_dir(&dir).unwrap();
            registration(&dir)
        });
        assert_eq!(crate::vms::registered().1.len(), 2);
        let kept = |when: &str| {
            for record in &records {
                assert!(record.exists(), "{when} keeps stale registrations");
            }
        };

        let all = || Options {
            all: true,
            ..Default::default()
        };
        let report = run_env(&e, &opts, || panic!("dry run must not ask")).unwrap();
        assert!(report.contains("dry run: nothing was removed"));
        assert!(report.contains("persistent storage contents will be lost"));
        kept("a dry run");
        assert!(run_env(&e, &all(), || Ok(false)).is_err());
        kept("a declined prune");
        assert!(run_env(&e, &all(), || bail!("no terminal")).is_err());
        kept("an unasked prune");
        for name in ["root.qcow2", "data.qcow2", "lifecycle/create", "dev.json"] {
            assert!(f.plan.state_dir.join(name).exists(), "{name}");
        }
        run_env(&e, &all(), || Ok(true)).unwrap();
        assert!(!f.plan.state_dir.join("root.qcow2").exists());
        assert!(!f.plan.state_dir.join("editor").exists());
        for record in &records {
            assert!(
                !record.exists(),
                "a confirmed prune drops stale registrations"
            );
        }
    }

    #[test]
    fn a_vm_started_in_storage_during_the_prompt_keeps_its_state() {
        let f = fixture("started");
        let e = env(&f.plan);
        let vm = f.plan.state_dir.join("editor/vm");
        std::fs::create_dir(&vm).unwrap();
        let run = std::cell::RefCell::new(None);
        let all = Options {
            all: true,
            ..Default::default()
        };
        let refused = run_env(&e, &all, || {
            // A run locks its state dir, then registers its VM.
            let dir = LockFile::new(open_dir(&vm).unwrap());
            lock(&dir).unwrap();
            registration(&vm);
            run.replace(Some(dir));
            Ok(true)
        })
        .unwrap_err();
        assert!(refused.to_string().contains("has started"), "{refused:#}");
        for name in ["editor/vm", "editor/vscode-server/data", "root.qcow2"] {
            assert!(f.plan.state_dir.join(name).exists(), "{name}");
        }
        drop(run);
        run_env(&e, &all, || Ok(true)).unwrap();
        assert!(!f.plan.state_dir.join("editor").exists());
    }

    #[test]
    fn declared_storage_overrides_a_boot_media_filename() {
        let f = fixture("overlap");
        let compose = f.plan.workspace.join("compose.yaml");
        let content = std::fs::read_to_string(&compose)
            .unwrap()
            .replace("data.qcow2", "root.qcow2");
        std::fs::write(compose, content).unwrap();
        run(
            &f.plan,
            &Options {
                yes: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(f.plan.state_dir.join("root.qcow2").exists());
    }

    #[test]
    fn options_default_to_images_and_allow_an_explicit_union() {
        use clap::Parser;
        #[derive(Parser)]
        struct Harness {
            #[command(flatten)]
            options: Options,
        }
        for (args, images, storage) in [
            (vec!["prune"], true, false),
            (vec!["prune", "--images"], true, false),
            (vec!["prune", "--storage"], false, true),
            (vec!["prune", "--images", "--storage"], true, true),
            (vec!["prune", "--all"], true, true),
        ] {
            let opts = Harness::parse_from(args).options;
            assert_eq!((opts.images(), opts.storage()), (images, storage));
        }
        assert!(Harness::try_parse_from(["prune", "--all", "--storage"]).is_err());
    }

    #[test]
    fn storage_cannot_select_identity_or_escape_above_state() {
        let mut f = fixture("protected");
        for relative in ["", "id_ed25519", "Lifecycle", "not-ready", "../repo"] {
            f.plan.managed_dirs = vec![f.plan.state_dir.join(relative)];
            assert!(
                run(
                    &f.plan,
                    &Options {
                        all: true,
                        yes: true,
                        ..Default::default()
                    }
                )
                .is_err(),
                "{relative}"
            );
            assert!(f.plan.state_dir.join("root.qcow2").exists());
            assert!(f.plan.state_dir.join("id_ed25519").exists());
        }
    }

    #[test]
    fn held_environment_and_service_locks_refuse_removal() {
        let f = fixture("locks");
        for dir in [&f.plan.state_dir, &f.plan.state_dir.join("svc-db")] {
            let held = LockFile::new(open_dir(dir).unwrap());
            lock(&held).unwrap();
            assert!(
                run(
                    &f.plan,
                    &Options {
                        yes: true,
                        storage: true,
                        ..Default::default()
                    }
                )
                .is_err()
            );
            assert!(f.plan.state_dir.join("root.qcow2").exists());
        }
    }

    #[test]
    fn symlinked_selected_paths_are_refused_but_links_inside_storage_are_not_followed() {
        let mut f = fixture("symlinks");
        let prune = |plan: &Plan, storage| {
            run(
                plan,
                &Options {
                    storage,
                    yes: true,
                    ..Default::default()
                },
            )
        };
        let link = f.plan.state_dir.join("root.qcow2");
        std::fs::remove_file(&link).unwrap();
        symlink(f.plan.workspace.join("external.qcow2"), &link).unwrap();
        let e = prune(&f.plan, false).unwrap_err();
        assert!(
            format!("{e:#}").contains("root.qcow2 is a symlink or an unexpected file type"),
            "{e:#}"
        );
        std::fs::remove_file(link).unwrap();
        symlink(&f.plan.workspace, f.plan.state_dir.join("escape")).unwrap();
        f.plan
            .managed_dirs
            .push(f.plan.state_dir.join("escape/subdir"));
        let e = prune(&f.plan, true).unwrap_err();
        assert!(
            format!("{e:#}").contains("prune path contains a symlink"),
            "{e:#}"
        );
        assert!(f.plan.state_dir.join("data.qcow2").exists());
        f.plan.managed_dirs.pop();
        symlink(&f.plan.workspace, f.plan.state_dir.join("cache/link")).unwrap();
        prune(&f.plan, true).unwrap();
        assert!(f.plan.workspace.join("external.qcow2").exists());
    }

    #[test]
    fn changed_selection_fails_before_removing_anything() {
        let f = fixture("changed");
        let e = env(&f.plan);
        let selected = select(&e, &Options::default(), &[]).unwrap();
        let path = f.plan.state_dir.join("root.qcow2");
        std::fs::rename(&path, path.with_extension("old")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(selected.remove(&e).is_err());
        assert!(f.plan.state_dir.join("lifecycle/create").exists());
        assert!(f.plan.state_dir.join("initramfs.cpio").exists());
    }

    #[test]
    fn stale_registry_entries_do_not_make_pruning_look_like_a_live_vm() {
        const CHILD: &str = "VK_TEST_PRUNE_STALE_REGISTRY";
        if crate::dev::testutil::child_marker(CHILD).is_some() {
            let f = fixture("stale-registry");
            let mut registrations = Vec::new();
            for state_dir in [&f.plan.state_dir, &f.plan.state_dir.join("svc-db")] {
                let entry = serde_json::from_value(serde_json::json!({
                    "state_dir": state_dir,
                    "pid": std::process::id(),
                    "label": "stale",
                    "exec_addr": "unused",
                    "created_secs": 0
                }))
                .unwrap();
                registrations.push(crate::vms::register(entry));
            }
            assert_eq!(
                std::fs::read_dir(crate::vms::registry_dir().unwrap())
                    .unwrap()
                    .count(),
                2
            );
            run(
                &f.plan,
                &Options {
                    yes: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(!f.plan.state_dir.join("root.qcow2").exists());
            assert!(!f.plan.state_dir.join("svc-db/db-overlay.qcow2").exists());
            // Check cleanup while the registration handles are still live.
            assert_eq!(
                std::fs::read_dir(crate::vms::registry_dir().unwrap())
                    .unwrap()
                    .count(),
                0,
                "a real prune prunes stale registrations"
            );
            drop(registrations);
            return;
        }
        let _guard = super::super::testutil::env_guard();
        let tmp = super::super::testutil::scratch("prune-registry");
        let output = crate::dev::testutil::child_test(
            "dev::prune::tests::stale_registry_entries_do_not_make_pruning_look_like_a_live_vm",
        )
        .env(CHILD, "1")
        .env("XDG_DATA_HOME", &tmp.0)
        .output()
        .unwrap();
        crate::dev::testutil::ran_alone(
            "dev::prune::tests::stale_registry_entries_do_not_make_pruning_look_like_a_live_vm",
            &output,
        );
    }

    #[test]
    fn missing_state_is_a_read_only_noop() {
        let f = fixture("missing");
        std::fs::remove_dir_all(&f.plan.state_dir).unwrap();
        assert!(
            run(&f.plan, &Options::default())
                .unwrap()
                .contains("nothing to remove")
        );
        assert!(!f.plan.state_dir.exists());
    }

    #[test]
    fn unrecorded_backings_warn_even_on_a_default_images_prune() {
        // The images pass alone can remove a loose disk whose name collides with boot media in
        // the state root. With no recorded backings to tell them apart, the preview must warn
        // even though --storage was not asked for.
        let f = fixture("legacy-images");
        let legacy = Env {
            state_dir: f.plan.state_dir.clone(),
            environment: "dev".into(),
            id: None,
            backings: None,
        };
        let report = run_env(
            &legacy,
            &Options {
                dry_run: true,
                ..Default::default()
            },
            || panic!("dry run must not ask"),
        )
        .unwrap();
        assert!(report.contains("declared storage was not recorded"));
    }

    #[test]
    fn env_of_state_reads_the_recorded_label_and_backings() {
        let f = fixture("env-of-state");
        let identity = super::super::Identity {
            digest: "d".into(),
            booted_secs: 0,
            created_by: String::new(),
            generation: String::new(),
            manifest: serde_json::json!({ "environment": "web" }),
            storage_backings: Some(vec![f.plan.state_dir.join("data.qcow2")]),
            readied_by_its_boot: true,
        };
        std::fs::write(
            f.plan.state_dir.join("dev.json"),
            serde_json::to_vec(&identity).unwrap(),
        )
        .unwrap();
        let e = env_of_state(&f.plan.state_dir);
        assert_eq!(e.state_dir, f.plan.state_dir);
        assert_eq!(e.environment, "web"); // the manifest's label, not the state-dir name
        assert_eq!(e.backings, Some(vec![f.plan.state_dir.join("data.qcow2")]));
    }

    /// What `vk gc` takes from a stopped environment: the images selection, without asking, the
    /// create hook rearmed and the next boot told; nothing from one whose storage was never
    /// recorded, nor from one in use; nothing at all on a dry run.
    #[test]
    fn reclaim_takes_the_images_of_a_recorded_environment_only() {
        let f = fixture("reclaim");
        let dir = &f.plan.state_dir;
        let hour = std::time::Duration::from_secs(3600);
        let stamp = |ago: std::time::Duration| {
            let stamp = dir.join(crate::run::ACTIVE_STAMP);
            std::fs::write(&stamp, b"").unwrap();
            File::open(&stamp)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - ago)
                .unwrap();
        };
        stamp(hour * 48);
        // `fixture` writes a placeholder `dev.json`: an environment booted by an older `vk`.
        assert_eq!(
            reclaim_images(dir, hour, false, false).unwrap(),
            Reclaimed::Unrecorded
        );
        assert!(dir.join("root.qcow2").exists());

        let record = |manifest: serde_json::Value| {
            let identity = super::super::Identity {
                digest: "d".into(),
                booted_secs: 0,
                created_by: String::new(),
                generation: String::new(),
                manifest,
                storage_backings: Some(vec![dir.join("data.qcow2")]),
                readied_by_its_boot: true,
            };
            std::fs::write(dir.join("dev.json"), serde_json::to_vec(&identity).unwrap()).unwrap();
        };
        // A create hook, or a record that does not say, keeps it unless asked.
        for manifest in [
            serde_json::json!({ "environment": "dev", "hooks": { "create": { "run": "x" } } }),
            serde_json::json!({ "environment": "dev" }),
        ] {
            record(manifest);
            assert_eq!(
                reclaim_images(dir, hour, false, false).unwrap(),
                Reclaimed::CreateHook
            );
        }
        record(serde_json::json!({ "environment": "dev", "hooks": { "create": null } }));
        let held = LockFile::new(open_dir(dir).unwrap());
        lock(&held).unwrap();
        let busy = reclaim_images(dir, hour, false, false)
            .unwrap_err()
            .to_string();
        assert!(busy.contains(IN_USE), "{busy}");
        drop(held);

        // Used again since the caller looked: the stamp read under the locks keeps it.
        stamp(std::time::Duration::ZERO);
        assert_eq!(
            reclaim_images(dir, hour, false, false).unwrap(),
            Reclaimed::Recent
        );
        stamp(hour * 48);
        // A leftover of a reclaim cut short goes with the next, and counts; a file merely
        // named like one does not.
        std::fs::write(dir.join(format!("{TRASH}1-root.qcow2")), b"old").unwrap();
        std::fs::write(dir.join(format!("{TRASH}x-notes.txt")), b"mine").unwrap();

        let Reclaimed::Images { files, bytes } = reclaim_images(dir, hour, false, true).unwrap()
        else {
            panic!("a recorded environment is reclaimed");
        };
        assert!(files >= 4 && bytes > 0, "{files} {bytes}");
        assert!(dir.join("root.qcow2").exists(), "a dry run removes nothing");
        assert!(!dir.join(RECLAIMED).exists());

        let real = reclaim_images(dir, hour, false, false).unwrap();
        assert_eq!(real, Reclaimed::Images { files, bytes });
        for name in ["root.qcow2", "svc-db/db-overlay.qcow2", "lifecycle/create"] {
            assert!(!dir.join(name).exists(), "{name}");
        }
        for name in [
            "roots/devcontainer.qcow2",
            "data.qcow2",
            "cache/nested/data",
            "dev.json",
        ] {
            assert!(dir.join(name).exists(), "{name}");
        }
        assert!(dir.join(RECLAIMED).exists());
        let trash: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .chain(std::fs::read_dir(dir.join("svc-db")).unwrap())
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.as_bytes().starts_with(TRASH.as_bytes()))
            .collect();
        assert_eq!(
            trash,
            vec![std::ffi::OsString::from(format!("{TRASH}x-notes.txt"))]
        );
    }

    #[test]
    fn env_of_state_falls_back_without_a_recorded_environment_or_backings() {
        let f = fixture("env-of-state-legacy");
        // A dev.json an older vk wrote: no environment in the manifest, no storage_backings.
        let identity = super::super::Identity {
            digest: "d".into(),
            booted_secs: 0,
            created_by: String::new(),
            generation: String::new(),
            manifest: serde_json::json!({}),
            storage_backings: None,
            readied_by_its_boot: false,
        };
        std::fs::write(
            f.plan.state_dir.join("dev.json"),
            serde_json::to_vec(&identity).unwrap(),
        )
        .unwrap();
        let e = env_of_state(&f.plan.state_dir);
        assert_eq!(e.backings, None);
        assert_eq!(
            e.environment,
            f.plan.state_dir.file_name().unwrap().to_string_lossy()
        );
        // A directory with no dev.json at all records nothing either.
        std::fs::remove_file(f.plan.state_dir.join("dev.json")).unwrap();
        assert_eq!(env_of_state(&f.plan.state_dir).backings, None);
    }

    #[test]
    fn prune_in_a_state_dir_goes_by_what_it_recorded() {
        const CHILD: &str = "VK_TEST_PRUNE_BY_NAME";
        if crate::dev::testutil::child_marker(CHILD).is_some() {
            let dir = super::super::plan::dev_state_base()
                .unwrap()
                .join("proj-1a2b");
            std::fs::create_dir_all(dir.join("roots")).unwrap();
            for (name, body) in [
                ("root.qcow2", "image"),
                ("roots/devcontainer.qcow2", "fixed storage"),
                ("data.qcow2", "recorded loose disk"),
                ("id_ed25519", "identity"),
            ] {
                std::fs::write(dir.join(name), body).unwrap();
            }
            let identity = super::super::Identity {
                digest: "d".into(),
                booted_secs: 0,
                created_by: String::new(),
                generation: String::new(),
                manifest: serde_json::json!({ "environment": "dev" }),
                storage_backings: Some(vec![dir.join("data.qcow2")]),
                readied_by_its_boot: true,
            };
            std::fs::write(dir.join("dev.json"), serde_json::to_vec(&identity).unwrap()).unwrap();
            run_in(
                &dir,
                None,
                &Options {
                    all: true,
                    yes: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(!dir.join("data.qcow2").exists()); // the recorded loose disk
            assert!(!dir.join("root.qcow2").exists()); // images
            assert!(!dir.join("roots").exists()); // fixed storage
            assert!(dir.join("id_ed25519").exists()); // identity, kept
            return;
        }
        let _guard = super::super::testutil::env_guard();
        let tmp = super::super::testutil::scratch("prune-by-name");
        let output = crate::dev::testutil::child_test(
            "dev::prune::tests::prune_in_a_state_dir_goes_by_what_it_recorded",
        )
        .env(CHILD, "1")
        .env("XDG_STATE_HOME", &tmp.0)
        .env("XDG_DATA_HOME", tmp.0.join("data"))
        .output()
        .unwrap();
        crate::dev::testutil::ran_alone(
            "dev::prune::tests::prune_in_a_state_dir_goes_by_what_it_recorded",
            &output,
        );
    }
}
