//! Executor abstraction: how a stage's instructions become a root filesystem.
//!
//! The driver (see [`super::build`]) walks the planned stages and calls these
//! primitives; the backend decides *how* each happens. Two backends:
//!   - [`DryRun`] records every primitive as a transcript line and touches nothing —
//!     it lets the parser + planner + driver be exercised end to end with no host,
//!     and is what the tests assert against.
//!   - [`Host`] builds the no-`RUN` subset (`FROM scratch` + `COPY`) entirely on the
//!     host: stage dirs + file copies, exported via virtkit's pure-Rust ext4 builder.
//!   - [`MicroVm`] builds the `FROM <image>` + `RUN` shape: pull/flatten the base with
//!     the OCI client into a bootable ext4 (agent injected, free space for writes),
//!     and run each `RUN` inside a microVM guest (a rw qcow2 overlay over the
//!     ext4, committed back so writes persist; egress via a `vk switch` so
//!     `apt`/`apk` work; root remounted read-only before teardown so the exported ext4
//!     is clean). Needs KVM; the VMM is the embedded libkrun, plus the guest kernel.
//!     `COPY --from=<stage>` and `RUN --mount=type=bind,from=<stage>` work by attaching
//!     the source stage's ext4 read-only and copying / bind-mounting inside the guest;
//!     `COPY` from the build context copies from the context shared over virtiofs,
//!     honoring `.dockerignore`.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use vk_ro_img::ChunkDirs;

use super::Ns;
use super::parser::{Cmdline, Copy, Mount};
use crate::blockrt::block_on;
use crate::timing::Timings;

/// An opaque handle to a stage's working filesystem (a host dir, an overlay, a VM
/// disk — the backend's choice). The label is for diagnostics/transcripts.
#[derive(Debug, Clone)]
pub struct Rootfs {
    pub label: String,
}

/// The mutable per-stage shell state that `ENV`/`WORKDIR`/`USER` (and, for the
/// exported runtime config, `ENTRYPOINT`/`CMD`/`EXPOSE`) accumulate and that each `RUN` — and
/// the exported image's runtime-config sidecar — sees. Seeded from the base image's
/// OCI config (or the parent stage's final state) so the values survive RUN-less
/// stages exactly as they would in Docker.
#[derive(Debug, Clone, Default)]
pub struct ShellState {
    pub env: Vec<(String, String)>,
    pub workdir: String,
    pub user: String,
    /// Entrypoint argv (shell form already wrapped as `/bin/sh -c`).
    pub entrypoint: Vec<String>,
    /// Default arguments appended to the entrypoint.
    pub cmd: Vec<String>,
    /// TCP ports the stage's `EXPOSE`s declare, on top of the ones its base image did — what a
    /// service built from a Dockerfile gates its readiness on, as a pulled one gates on the
    /// `ExposedPorts` of its OCI config.
    pub exposed_ports: Vec<u16>,
    /// The resolver sets in-scope `ARG` values only for `RUN`. They go into the
    /// step's environment and stay out of the runtime config. `ENV` lives in `env`.
    /// As in Docker, the shell expands `$VAR` in shell-form RUN commands.
    pub build_args: Vec<(String, String)>,
    /// The shell a `SHELL` or the base image's config names, empty for the default. A Linux
    /// build runs every shell-form RUN with `/bin/sh` regardless; only a heredoc RUN checks it.
    pub shell: Vec<String>,
}

/// How a `RUN`'s `--mount=…,from=` resolves: the source stage's committed rootfs.
pub struct ResolvedMount<'a> {
    /// The parsed mount (target/source/ro) — read by the microVM backend when it
    /// wires the mount into the guest; the dry-run backend only needs `from`.
    #[allow(dead_code)]
    pub spec: &'a Mount,
    pub from: Option<&'a Rootfs>,
}

/// Output container for an exported image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImageFormat {
    /// Sparse raw ext4 used by `vk build --out` and registry bundles. Its apparent size
    /// equals the filesystem size.
    #[default]
    Raw,
    /// Qcow2 allocating only written clusters, used for run roots and build-tier unit images.
    Qcow2,
}

/// An open exported image awaiting publication. The caller applies UUID and journal fix-ups
/// through [`Exported::io`], then finalizes it with [`Exported::finish`]. `Dry` represents
/// a dry run with no output.
pub enum Exported {
    Raw(std::fs::File),
    Qcow2(crate::qcow2::Qcow2Writer),
    Dry,
}

impl Exported {
    pub fn io(&mut self) -> Option<&mut dyn crate::ext4::BlockIo> {
        match self {
            Exported::Raw(f) => Some(f),
            Exported::Qcow2(w) => Some(w),
            Exported::Dry => None,
        }
    }
    /// Close the image, writing qcow2 metadata when needed.
    pub fn finish(self) -> Result<()> {
        match self {
            Exported::Qcow2(w) => w.finish(),
            Exported::Raw(_) | Exported::Dry => Ok(()),
        }
    }
    /// Open the raw image at `out` for fix-ups.
    fn raw(out: &Path) -> Result<Exported> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(out)
            .map(Exported::Raw)
            .with_context(|| format!("opening {}", out.display()))
    }
}

// from_image/from_scratch/from_stage take &mut self (they mutate backend state and
// return a handle, not a constructor) — the `from_*` name reads best for "a rootfs
// derived from X", so opt out of the wrong-self-convention lint.
#[allow(clippy::wrong_self_convention)]
pub trait Executor {
    /// A stage based on an external image: pull + flatten to a writable working rootfs
    /// labelled by the stage (so later `--from=<stage>` resolves to it).
    fn from_image(&mut self, stage: &str, image: &str) -> Result<Rootfs>;
    /// The empty base (`FROM scratch`), labelled by the stage.
    fn from_scratch(&mut self, stage: &str) -> Result<Rootfs>;
    /// Fork a prior stage's committed rootfs into a new writable working rootfs for
    /// `stage`.
    fn from_stage(&mut self, stage: &str, parent: &Rootfs) -> Result<Rootfs>;
    /// Pull an external image as a read-only source for `COPY --from=<image>` /
    /// `RUN --mount=…,from=<image>` (not a build stage).
    fn pull(&mut self, image: &str) -> Result<Rootfs>;
    /// Materialize the named build context `name` (`--build-context <name>=<dir>`) as a
    /// read-only source labelled `context/<name>`, so `COPY --from=<name>` /
    /// `RUN --mount=…,from=<name>` read the host directory `dir` — files outside the
    /// stage's own build context. Under the microVM backend a `COPY` from it honours the
    /// directory's own `.dockerignore`, as a context COPY does; a `RUN --mount=type=bind` from
    /// it sees the unfiltered tree, as it does for the stage's own context. Default: unsupported.
    fn context_source(&mut self, _name: &str, _dir: &Path) -> Result<Rootfs> {
        bail!("this backend does not support named build contexts")
    }
    /// Size the guest for the stage about to be built (`# vk: mem=…` above its `FROM`),
    /// before it is admitted or booted. Called for every stage, so an unset field must
    /// restore the build-wide default rather than keep the last stage's. No-op for a
    /// backend that boots no guest.
    fn set_stage_guest(&mut self, _hint: &super::parser::GuestHint) {}
    /// The stage holds a build slot, one of `active` held right now (itself included).
    /// Called after [`Self::set_stage_guest`] and before the guest boots, so a backend
    /// sharing the host's CPUs out among the stages running at once can size this one
    /// ([`BuildCpus::Shared`]). No-op for a backend that boots no guest.
    fn stage_admitted(&mut self, _active: usize) {}
    /// Guest RAM reserved before this backend starts a stage, in MiB.
    ///
    /// Guest-less backends return `None` and bypass memory admission.
    fn stage_mem_mib(&self) -> Option<u64> {
        None
    }
    /// Execute a `RUN` over `fs` with the accumulated shell state and resolved mounts.
    /// `heredoc` is the command as written when `cmd` carries heredoc bodies: what a
    /// message about the step names, since the bodies are file contents.
    fn run(
        &mut self,
        fs: &Rootfs,
        cmd: &Cmdline,
        heredoc: Option<&str>,
        mounts: &[ResolvedMount<'_>],
        state: &ShellState,
    ) -> Result<()>;
    /// Apply a `COPY` into `fs` (from the build context, or `from`'s committed rootfs).
    /// `workdir` is the active `WORKDIR`, against which a relative destination resolves
    /// (Docker semantics).
    fn copy(&mut self, fs: &Rootfs, op: &Copy, from: Option<&Rootfs>, workdir: &str) -> Result<()>;
    /// Create the absolute `WORKDIR` path in `fs` and any missing parents, as BuildKit
    /// does. New directories belong to the active `USER` (`user[:group]`, `None` for
    /// root). Existing directories stay unchanged.
    fn workdir(&mut self, fs: &Rootfs, dir: &str, owner: Option<&str>) -> Result<()>;

    /// Declare a stage's inputs before its instructions run: the stages it will
    /// `COPY --from` / `RUN --mount=from` (their committed rootfs), and its build
    /// context (what `COPY` without `--from` resolves against — per stage, since each
    /// stage copies from the context of the Dockerfile that declared it). A backend
    /// attaches/mounts them here (default: nothing).
    fn stage_sources(&mut self, _sources: &[Rootfs], _context: &Path) -> Result<()> {
        Ok(())
    }

    /// The base image's inherited config (`ENV`/`USER`/`WORKDIR`) for `FROM <image>`,
    /// so a stage's `RUN`s start with the base's environment (default: empty).
    fn base_config(&mut self, _image: &str) -> Result<crate::oci::ImageConfig> {
        Ok(crate::oci::ImageConfig::default())
    }
    /// The base image's manifest digest, for the cache key so a moved tag busts the cache.
    /// `None` (the default, and any resolve failure) keys by the image ref instead. The real
    /// backends share one process-wide memo ([`base_digest`]), so every key a process computes
    /// resolves a given base once and agrees on the answer.
    fn resolve_base_digest(&mut self, _image: &str) -> Option<String> {
        None
    }
    /// Export `fs` as bootable ext4 in `format`, leaving it open for caller fix-ups.
    fn export_ext4(&mut self, fs: &Rootfs, out: &Path, format: ImageFormat) -> Result<Exported>;

    /// Instruction-level cache (default: no cache). `key` is the chained content hash
    /// up to and including an instruction; the backend stores/loads the resulting
    /// rootfs snapshot keyed by it.
    /// Is a snapshot for `key` available?
    fn cache_has(&mut self, _key: &str) -> bool {
        false
    }
    /// [`Executor::cache_has`] for every key, in order. The default asks one at a time; a
    /// backend whose probe is a round-trip answers them all in one.
    fn cache_has_many(&mut self, keys: &[&str]) -> Vec<bool> {
        keys.iter().map(|k| self.cache_has(k)).collect()
    }
    /// Restore the snapshot keyed `key` as `fs`'s current state.
    fn cache_restore(&mut self, _fs: &Rootfs, _key: &str) -> Result<()> {
        Ok(())
    }
    /// Whether the restored `fs` still has the build guest's files from a mid-stage snapshot.
    fn restored_mid_stage(&mut self, _fs: &Rootfs) -> bool {
        false
    }
    /// Boot `fs` so `stage_end` can remove the guest's files and cache the result under `key`.
    fn finish_restored(&mut self, _fs: &Rootfs, _key: &str) -> Result<()> {
        Ok(())
    }
    /// Save `fs`'s current state under `key` (best-effort).
    fn cache_save(&mut self, _fs: &Rootfs, _key: &str) -> Result<()> {
        Ok(())
    }

    /// Acquire a build-once lock on `key` (a stage's final content hash), so peers building
    /// the same stage don't duplicate it: the runners sharing a remote vk-registry cache
    /// through its lock endpoint, or the processes of this host sharing a local one. `None`
    /// = uncoordinated (no cache, or its lock cannot be taken). The guard releases on drop.
    /// `on_wait` is called at most once with the current holder's identity if the lock is
    /// contended, before parking. Default: no lock.
    fn build_lock(
        &mut self,
        _key: &str,
        _on_wait: &mut dyn FnMut(&str),
    ) -> Option<crate::registry::BuildLock> {
        None
    }

    /// Did `key` (a stage's final content hash) already fail to build earlier in this same
    /// CI pipeline? A backend backed by a remote vk-registry checks its failure memo;
    /// default: never (no memoized failure — local cache, no cache, or outside CI).
    fn check_build_failure(&mut self, _key: &str) -> Option<vk_registry::FailInfo> {
        None
    }
    /// Record that `key` just failed to build, so a peer in this same pipeline — another
    /// job needing the same content-key, or this job's own runner-level retry — fails fast
    /// instead of repeating the same doomed build. Default: nowhere to record it.
    fn report_build_failure(&mut self, _key: &str, _reason: &str) {}

    /// Finalize a stage once all its instructions have run (default: nothing). The
    /// microVM backend uses this to shut down the stage's long-lived guest, whose writes
    /// are already persisted in the stage image (the booted disk). `final_key` is the
    /// stage's last content key, so a backend that changes the image while shutting down
    /// can re-cache it under the key a later build will restore — and under no other.
    fn stage_end(&mut self, _fs: &Rootfs, _final_key: Option<&str>) -> Result<()> {
        Ok(())
    }

    /// Route this stage's guest command output through `sink` (the build progress
    /// reporter, which line-buffers + stage-prefixes it). Default: ignored — only the
    /// microVM backend runs guests that produce output.
    fn set_output_sink(&mut self, _sink: crate::guestexec::OutputSink) {}

    /// Count this stage's registry pulls into `meter` (the progress reporter's per-stage
    /// meter), so a plain build's heartbeat can say how far a long restore has got. Default:
    /// ignored — only the microVM backend pulls from a registry.
    fn set_transfer_meter(&mut self, _meter: Arc<crate::registry::TransferMeter>) {}

    /// Give this stage the build-wide cancellation token so a RUN executing in its guest
    /// is interrupted when another stage fails. Default: ignored — only the microVM
    /// backend boots guests that a cancellation can interrupt.
    fn set_cancel(&mut self, _cancel: CancellationToken) {}

    /// Declare whether this stage runs its RUNs on the base image's own kernel
    /// (`FROM --kernel=image`) rather than vk's embedded build kernel. Called at stage
    /// begin, before the first boot. Default: ignored — only the microVM backend boots.
    fn stage_kernel(&mut self, _image_kernel: bool) {}
}

/// Records every primitive without doing anything — drives the whole pipeline on any
/// host so the frontend/planner/driver are testable, and doubles as `--dry-run`.
#[derive(Default)]
pub struct DryRun {
    pub transcript: Vec<String>,
}

impl DryRun {
    pub fn new() -> Self {
        Self::default()
    }
    /// Record a transcript line; return a rootfs handle labelled `label`.
    fn emit(&mut self, line: String, label: &str) -> Rootfs {
        self.transcript.push(line);
        Rootfs {
            label: label.to_string(),
        }
    }
}

impl Executor for DryRun {
    fn from_image(&mut self, stage: &str, image: &str) -> Result<Rootfs> {
        Ok(self.emit(format!("from-image {stage} ({image})"), stage))
    }
    fn from_scratch(&mut self, stage: &str) -> Result<Rootfs> {
        Ok(self.emit(format!("from-scratch {stage}"), stage))
    }
    fn from_stage(&mut self, stage: &str, parent: &Rootfs) -> Result<Rootfs> {
        Ok(self.emit(format!("from-stage {stage} (<- {})", parent.label), stage))
    }
    fn pull(&mut self, image: &str) -> Result<Rootfs> {
        let label = image_source_label(image);
        Ok(self.emit(format!("pull {image}"), &label))
    }
    fn context_source(&mut self, name: &str, dir: &Path) -> Result<Rootfs> {
        let label = context_source_label(name);
        Ok(self.emit(format!("context-source {name} ({})", dir.display()), &label))
    }
    fn run(
        &mut self,
        _fs: &Rootfs,
        cmd: &Cmdline,
        heredoc: Option<&str>,
        mounts: &[ResolvedMount<'_>],
        state: &ShellState,
    ) -> Result<()> {
        let froms: Vec<&str> = mounts
            .iter()
            .filter_map(|m| m.from.map(|f| f.label.as_str()))
            .collect();
        self.transcript.push(format!(
            "run [user={} cwd={} mounts_from={:?}] {}",
            state.user,
            state.workdir,
            froms,
            // a heredoc's opener: its bodies are file contents, not the command
            heredoc.map_or_else(|| render_cmd(cmd), str::to_string)
        ));
        Ok(())
    }
    fn copy(
        &mut self,
        _fs: &Rootfs,
        op: &Copy,
        from: Option<&Rootfs>,
        workdir: &str,
    ) -> Result<()> {
        self.transcript.push(format!(
            "copy from={} {:?} -> {}",
            from.map(|f| f.label.as_str()).unwrap_or("context"),
            op.sources,
            resolve_copy_dest(&op.dest, workdir)
        ));
        Ok(())
    }
    fn workdir(&mut self, _fs: &Rootfs, dir: &str, owner: Option<&str>) -> Result<()> {
        self.transcript
            .push(format!("workdir {dir} [owner={}]", owner.unwrap_or("root")));
        Ok(())
    }
    fn stage_sources(&mut self, sources: &[Rootfs], context: &Path) -> Result<()> {
        // The declaration itself, not just its effect: a real backend can only attach a source
        // it was told about before the boot, so a test has to be able to see what was declared.
        let labels: Vec<&str> = sources.iter().map(|s| s.label.as_str()).collect();
        self.transcript.push(format!("stage-sources {labels:?}"));
        self.transcript
            .push(format!("stage-context {}", context.display()));
        Ok(())
    }
    fn export_ext4(&mut self, fs: &Rootfs, out: &Path, _format: ImageFormat) -> Result<Exported> {
        self.transcript
            .push(format!("export-ext4 {} -> {}", fs.label, out.display()));
        Ok(Exported::Dry)
    }
}

/// A RUN step's environment (`NAME=value`): the stage's ENV, then its ARG.
fn run_env(state: &ShellState) -> Vec<String> {
    (state.env.iter().chain(&state.build_args))
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// Build the guest shell's argv and environment (`NAME=value`) for a shell-form RUN
/// step with the stage's ENV, ARG and WORKDIR.
fn run_invocation(shell: &str, heredoc: bool, state: &ShellState) -> (Vec<String>, Vec<String>) {
    // Use Docker's default shell by absolute path. The image's PATH may omit it.
    const SH: &str = "/bin/sh";
    // As in Docker, the shell expands `$VAR` in the raw RUN command. Pass ENV and
    // ARG through the environment because the guest logs argv and only the names
    // of environment entries.
    let mut env = run_env(state);
    // WORKDIR creates its directory, but an inherited one may be missing or a RUN
    // may have removed it. As in Docker, try to create it before `cd`. Ignore mkdir
    // errors so a non-root RUN can still enter an existing directory.
    let q = crate::shell::quote(&state.workdir);
    if heredoc {
        // Pass the script in a variable unused by ENV or ARG. Unset it before
        // running any commands so children do not inherit it. Start the script
        // on its own line because a heredoc can be empty.
        let mut carrier = String::from("VK_RUN_SCRIPT");
        while (state.env.iter().chain(&state.build_args)).any(|(k, _)| *k == carrier) {
            carrier.push('_');
        }
        env.push(format!(
            "{carrier}=unset {carrier}; mkdir -p {q} 2>/dev/null; cd {q} || exit\n{shell}"
        ));
        // `?`: a script that failed to arrive fails the step rather than running nothing.
        let argv = vec![
            SH.to_string(),
            "-c".to_string(),
            format!("eval \"${{{carrier}?}}\""),
        ];
        (argv, env)
    } else {
        let script = format!("mkdir -p {q} 2>/dev/null; cd {q} && {shell}");
        (vec![SH.to_string(), "-c".to_string(), script], env)
    }
}

/// A RUN step's argv, environment (`NAME=value`) and optional working directory.
/// As in Docker, the agent starts the exec form directly in WORKDIR regardless
/// of SHELL. The shell script creates and enters WORKDIR itself.
fn run_command(
    cmd: &Cmdline,
    heredoc: bool,
    state: &ShellState,
) -> (Vec<String>, Vec<String>, Option<String>) {
    match cmd {
        Cmdline::Shell(script) => {
            let (argv, env) = run_invocation(script, heredoc, state);
            (argv, env, None)
        }
        Cmdline::Exec(argv) => (argv.clone(), run_env(state), Some(state.workdir.clone())),
    }
}

/// Use the agent because `FROM scratch` has no `mkdir`. It creates `dir` and
/// missing parents for `owner` (`user[:group]`, `None` for root) and leaves
/// existing directories unchanged.
fn mkdir_argv(dir: &str, owner: Option<&str>) -> Vec<String> {
    let mut argv = vec![GUEST_AGENT.to_string(), "mkdir".to_string()];
    if let Some(owner) = owner {
        argv.push("--chown".into());
        argv.push(owner.to_string());
    }
    argv.push(dir.to_string());
    argv
}

/// Unmount guest targets in order and report all failed targets. A leftover mount can
/// divert the next step's writes from its layer. Stop on a transport error to preserve
/// its kind and avoid waiting on an unresponsive guest for each remaining target.
fn unmount_all<'a>(
    session: &crate::run::VmSession,
    targets: impl Iterator<Item = &'a String>,
    sink: &crate::guestexec::OutputSink,
) -> Result<()> {
    let mut left: Vec<&str> = Vec::new();
    for target in targets {
        let um = [GUEST_AGENT.to_string(), "umount".into(), target.clone()];
        match block_on(session.exec(&um, None, sink)) {
            Ok(0) => {}
            Ok(_) => left.push(target),
            Err(e) => return Err(e.context(format!("unmounting {target}"))),
        }
    }
    if left.is_empty() {
        Ok(())
    } else {
        bail!("could not unmount {}", left.join(", "))
    }
}

/// Reverse setup order so a mount covering an earlier one comes down first.
fn teardown_order<'a>(
    scratch: Option<&'a String>,
    binds: impl Iterator<Item = (Option<&'a String>, &'a String)>,
    tmpfs: impl Iterator<Item = &'a String>,
) -> Vec<&'a String> {
    let mut setup: Vec<&String> = scratch
        .into_iter()
        .chain(binds.flat_map(|(device, target)| device.into_iter().chain([target])))
        .chain(tmpfs)
        .collect();
    setup.reverse();
    setup
}

/// Teardown I/O errors take precedence and skip the second OOM count. Other teardown errors
/// stay in the diagnostic. A higher count classifies the failure as out of memory. A missing
/// second count after a valid first reading classifies it as a timeout. The build skips
/// failure caching for both I/O error kinds.
fn step_failure(
    kills_before: Option<u64>,
    oom_after: impl FnOnce() -> Option<u64>,
    failure: String,
    teardown: Result<()>,
) -> anyhow::Error {
    let failure = match teardown {
        Err(e) if e.chain().any(|c| c.is::<std::io::Error>()) => return e.context(failure),
        Err(e) => format!("{failure} ({e:#})"),
        Ok(()) => failure,
    };
    let cause = match oom_during(kills_before, oom_after()) {
        Some(true) => (
            std::io::ErrorKind::OutOfMemory,
            "the guest ran out of memory",
        ),
        None if kills_before.is_some() => (
            std::io::ErrorKind::TimedOut,
            "the guest did not say whether it ran out of memory",
        ),
        _ => return anyhow::anyhow!(failure),
    };
    anyhow::Error::new(std::io::Error::new(cause.0, cause.1)).context(failure)
}

fn oom_during(before: Option<u64>, after: Option<u64>) -> Option<bool> {
    Some(after? > before?)
}

/// Identify a failed heredoc RUN by its opener to keep file contents out of the error.
fn run_failure(code: impl std::fmt::Display, shell: &str, heredoc: Option<&str>) -> String {
    format!("RUN exited {code}: {}", heredoc.unwrap_or(shell))
}

fn render_cmd(cmd: &Cmdline) -> String {
    match cmd {
        Cmdline::Shell(s) => s.clone(),
        Cmdline::Exec(v) => format!("{v:?}"),
    }
}

/// Base-image manifest digests this process has resolved. Process-wide rather than per
/// executor because one `build:` unit is keyed several times over — addressed, built, and
/// re-checked by `vk list --stale` — each through a fresh [`Planner`], and a tag-pinned base
/// costs a live registry request every time. Consistency matters more than the requests: a
/// failed resolve keys the stage by the bare ref instead (see `super::resolve_stages`), and
/// `ensure::ensure_build_tier` names a tier dir from one computation's key while the build
/// stamps the ext4 with its own — so two that disagreed about whether the registry answered
/// leave an entry no freshness check can accept, rebuilt from scratch on every start.
///
/// A failure is therefore memoized like an answer, and that is what agreement costs: one
/// unreachable registry keys everything by ref for the rest of the process, so
/// `--require-cached` keeps refusing and a ref-keyed entry an earlier outage left behind is
/// taken as fresh. A loud, consistent miss beats a split cache. `BTreeMap` because
/// `HashMap::new` is not `const`, so it cannot initialize a `static`.
///
/// An image asked for with a credential ([`base_creds`]) is memoized apart from the same image
/// asked for anonymously, so a build that could not read it does not decide for one that can.
static BASE_DIGESTS: Mutex<BTreeMap<String, Option<String>>> = Mutex::new(BTreeMap::new());

/// The manifest digest for `image`, resolved once per process. `None` — including any resolve
/// failure — means the caller keys by the bare image ref.
fn base_digest(registry: Option<&crate::config::Registry>, image: &str) -> Option<String> {
    let creds = match base_creds(registry, image) {
        Ok(creds) => creds,
        Err(e) => {
            eprintln!("virtkit: digest resolve failed for {image} ({e:#}) — keying by ref");
            return None;
        }
    };
    let memo = match creds.is_some() {
        true => format!("{image} (authenticated)"),
        false => image.to_string(),
    };
    memoized_digest(&memo, || {
        let resolved = match &creds {
            Some(creds) => block_on(crate::oci::resolve_digest_auth(image, creds)),
            None => block_on(crate::oci::resolve_digest(image)),
        };
        match resolved {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("virtkit: digest resolve failed for {image} ({e:#}) — keying by ref");
                None
            }
        }
    })
}

/// The credential a `FROM` image is pulled with: `registry`'s, resolved now, when the image is
/// on that registry's host; `None` for any other host, which is asked anonymously, so no
/// credential leaves for a registry it was not given for.
fn base_creds(
    registry: Option<&crate::config::Registry>,
    image: &str,
) -> Result<Option<crate::oci::Creds>> {
    let Some(rg) = registry else {
        return Ok(None);
    };
    let Some((base, _)) = rg.base_url() else {
        return Ok(None);
    };
    let authority = base.split_once("://").map_or(base.as_str(), |(_, a)| a);
    let Ok(reference) = image.parse::<oci_client::Reference>() else {
        return Ok(None);
    };
    if !reference.registry().eq_ignore_ascii_case(authority) {
        return Ok(None);
    }
    crate::oci::Creds::from_registry(rg)
        .map(Some)
        .with_context(|| format!("the credential for {image}"))
}

/// Resolve the `FROM` manifest digest afresh with the build's credential ([`base_creds`]).
/// Propagate errors that make [`base_digest`] fall back to the image reference as the cache key.
pub async fn base_image_digest(
    registry: Option<&crate::config::Registry>,
    image: &str,
) -> Result<String> {
    match base_creds(registry, image)? {
        Some(creds) => crate::oci::resolve_digest_auth(image, &creds).await,
        None => crate::oci::resolve_digest(image).await,
    }
}

/// [`base_creds`], or anonymous.
fn pull_creds(
    registry: Option<&crate::config::Registry>,
    image: &str,
) -> Result<crate::oci::Creds> {
    Ok(base_creds(registry, image)?.unwrap_or_else(crate::oci::Creds::anonymous))
}

/// Fetch by the resolved digest, or by the original image ref if resolution failed.
fn base_fetch_ref(image: &str, digest: Option<&str>) -> Result<String> {
    match digest {
        Some(d) => crate::oci::pinned_ref(image, d),
        None => Ok(image.to_string()),
    }
}

/// [`base_digest`] without the registry: look `image` up in the memo and call `resolve` only
/// on a miss. Split out so a test can prove the memoization — including that a failure is
/// remembered — without a network.
fn memoized_digest(image: &str, resolve: impl FnOnce() -> Option<String>) -> Option<String> {
    // Recovering a poisoned guard rather than propagating: `resolve` runs outside the lock and
    // is the only thing here that can panic, so a poisoned guard still hands back an intact map.
    if let Some(d) = BASE_DIGESTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(image)
        .cloned()
    {
        return d;
    }
    let d = resolve();
    // Resolved outside the lock: `oci::resolve_digest` carries no timeout, and holding it would
    // stall every other base in the process behind one unreachable registry. The first answer
    // stored wins, so two threads racing the same base still return the same one.
    BASE_DIGESTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(image.to_string())
        .or_insert(d)
        .clone()
}

/// A non-building backend that answers only the read-only queries the key/scope resolution
/// needs — the base manifest digest and base image config, resolved over the network exactly
/// as a real build does. It never materializes a rootfs, so it lets
/// `docker-hash` compute each stage's cache key (via `resolve_stages`) without pulling,
/// running, or copying anything. Memoizes the base config it pulls, so a base shared by
/// several stages is fetched once; the digest memo behind [`base_digest`] outlives it.
#[derive(Default)]
pub struct Planner {
    configs: HashMap<String, crate::oci::ImageConfig>,
    /// The registry whose images are asked for with its credential ([`base_creds`]).
    registry: Option<crate::config::Registry>,
}

impl Planner {
    /// A planner asking `registry` for the images on its host with its credential.
    pub fn new(registry: Option<crate::config::Registry>) -> Self {
        Planner {
            configs: HashMap::new(),
            registry,
        }
    }
}

// resolve_stages only calls resolve_base_digest + base_config; the materialization
// primitives are unreachable on this backend (it never builds), so they error.
impl Executor for Planner {
    fn resolve_base_digest(&mut self, image: &str) -> Option<String> {
        base_digest(self.registry.as_ref(), image)
    }
    fn base_config(&mut self, image: &str) -> Result<crate::oci::ImageConfig> {
        if let Some(c) = self.configs.get(image) {
            return Ok(c.clone());
        }
        let fetch = base_fetch_ref(image, self.resolve_base_digest(image).as_deref())?;
        let c = block_on(crate::oci::pull_config(
            &fetch,
            &pull_creds(self.registry.as_ref(), image)?,
        ))?;
        self.configs.insert(image.to_string(), c.clone());
        Ok(c)
    }
    fn from_image(&mut self, _stage: &str, _image: &str) -> Result<Rootfs> {
        bail!("Planner backend does not materialize stages")
    }
    fn from_scratch(&mut self, _stage: &str) -> Result<Rootfs> {
        bail!("Planner backend does not materialize stages")
    }
    fn from_stage(&mut self, _stage: &str, _parent: &Rootfs) -> Result<Rootfs> {
        bail!("Planner backend does not materialize stages")
    }
    fn pull(&mut self, _image: &str) -> Result<Rootfs> {
        bail!("Planner backend does not materialize stages")
    }
    fn run(
        &mut self,
        _fs: &Rootfs,
        _cmd: &Cmdline,
        _heredoc: Option<&str>,
        _mounts: &[ResolvedMount<'_>],
        _state: &ShellState,
    ) -> Result<()> {
        bail!("Planner backend does not run instructions")
    }
    fn copy(
        &mut self,
        _fs: &Rootfs,
        _op: &Copy,
        _from: Option<&Rootfs>,
        _workdir: &str,
    ) -> Result<()> {
        bail!("Planner backend does not run instructions")
    }
    fn workdir(&mut self, _fs: &Rootfs, _dir: &str, _owner: Option<&str>) -> Result<()> {
        bail!("Planner backend does not run instructions")
    }
    fn export_ext4(&mut self, _fs: &Rootfs, _out: &Path, _format: ImageFormat) -> Result<Exported> {
        bail!("Planner backend does not export")
    }
}

/// Reserve 32 GiB in 4 KiB blocks for large toolchains, large package installs and
/// whole-root copies. The ext4 image is sparse. Overlays and registry pushes can
/// skip holes, though the larger filesystem still needs metadata.
const STAGE_FREE_BLOCKS: u64 = 32 * 1024 * 1024 * 1024 / 4096;

/// The microVM backend: a stage is a bootable ext4 (the OCI base pulled + flattened; the agent
/// rides the initramfs and is never baked in), `RUN` boots it in a microVM guest with egress
/// per the build's [`BuildNet`](crate::build::BuildNet) policy (a `vk switch`,
/// unrestricted by default) and execs the command — changes persist and the exported ext4
/// is left clean. A `COPY` / `RUN --mount=from` source — another stage or an external image —
/// is attached read-only as its own disk for the instructions that read it. Each stage's ext4
/// lives under `scratch`.
pub struct MicroVm {
    kernel: PathBuf,
    /// virtkit-agent binary, injected as PID 1 into each stage's ext4 so the guest
    /// can boot and serve the exec channel.
    agent: PathBuf,
    scratch: PathBuf,
    /// The current stage's guest size — the build-wide default, or what its `# vk:` line
    /// asked for ([`Executor::set_stage_guest`]); the vCPUs also settle at admission
    /// ([`Executor::stage_admitted`]) when the build shares the host's CPUs out.
    cpus: u32,
    mem: String,
    /// The current stage asked for its own vCPU count (`# vk: cpus=`, `--stage-cpus`), so
    /// admission leaves `cpus` alone.
    cpus_pinned: bool,
    /// The build-wide `[build] cpus` / `[build] mem`, kept so a stage with no hint (or a
    /// hint that sets only one of the two) goes back to them rather than inheriting the
    /// last stage's size.
    build_cpus: BuildCpus,
    build_mem: String,
    boot_timeout_secs: u64,
    /// `--debug`: e2fsck each stage snapshot as it crosses the cache (after a load, before
    /// an upload) to catch a corrupt ext4 early. Best-effort; adds an fsck per instruction.
    debug: bool,
    /// instruction-cache registry: each instruction's resulting ext4 is pushed here
    /// keyed by its chained content hash, and pulled back on a rebuild hit. The CDC
    /// chunk dedup makes successive snapshots share almost all blobs. `None` = no cache.
    cache: Option<crate::config::Registry>,
    /// The registry whose `FROM` images are pulled with its credential ([`base_creds`]);
    /// every other host anonymously.
    base_registry: Option<crate::config::Registry>,
    /// stage label → its ext4 image path. Shared across concurrent stage workers
    /// (a fork / `COPY --from` reads a dep's committed image): the driver commits a
    /// stage before unblocking its dependents, so the write happens-before the read.
    images: Arc<Mutex<HashMap<String, PathBuf>>>,
    /// Per-image-source materialization guard, shared across workers like `images`: `pull`'s
    /// memo check and the pull/flatten that follows it write one scratch ext4 named by the
    /// image, so two stages reading the same `--from=<image>` must not race — the loser would
    /// rewrite an ext4 the winner already has attached to a booted guest.
    image_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// The lease on the store blobs the build's lazy views read by path, shared across workers
    /// like `images` (a fork reads its parent's view): held until the last worker is dropped,
    /// past every guest that reads one.
    lease: Arc<crate::registry::BuildLease>,
    /// The directories the build's lazy views were made over, shared across workers like
    /// `lease`: every guest that reads one is handed them, and the host reads a stage's image
    /// through them ([`Self::held_dirs`]).
    chunk_dirs: Arc<Mutex<ChunkDirs>>,
    /// the current stage's long-lived guest (booted on its first RUN, reused for the
    /// rest, committed + torn down by `stage_end`). `None` between stages.
    session: Option<crate::run::VmSession>,
    /// `FROM --kernel=image`: the current stage runs its RUNs on the base image's own
    /// kernel, not vk's embedded build kernel. Set by `stage_kernel`, cleared at `stage_end`.
    stage_image_kernel: bool,
    /// The (kernel, preinit initramfs) extracted from a `--kernel=image` stage's rootfs,
    /// prepared once at its first boot (flatten the rootfs to raw + `fullvm::prepare`) and
    /// reused across the stage's reboots. Cleared at `stage_end`.
    image_kernel_boot: Option<crate::fullvm::FullVmBoot>,
    /// `vk build --disk`: a caller-owned raw disk attached rw as `/dev/vdb` to this
    /// worker's RUN guests (set only on the target stage's worker). Its writes are the
    /// build artifact; never snapshotted, created, or removed by vk.
    out_disk: Option<PathBuf>,
    /// Instruction keys this worker must never restore from or save to the cache — the
    /// `--disk` target stage's steps, whose disk output the cache does not capture. Empty
    /// for every normal stage. See [`MicroVm::set_uncacheable`].
    uncacheable_keys: std::collections::HashSet<String>,
    /// immutable manifest digest of the current parent's cached snapshot — the *only*
    /// reference a diff push fetches its reusable parent chunks by. Never fall back to
    /// fetching by a mutable cache-key tag instead: concurrent builds of the same instruction
    /// clobber the tag with byte-different but equivalent content, so re-fetching parent
    /// chunks by tag can splice another build's bytes onto this stage's actual backing and
    /// corrupt the reused (unchanged) regions. `None` means no known-safe parent (seeded on
    /// `from_image` when the base wasn't itself pulled from cache, or after a push whose
    /// digest we don't have) — `parent_for_push` then does a full re-chunk rather than risk a
    /// tag-based lookup.
    parent_digest: Option<String>,
    /// shared timing collector: fine-grained phase probes (`VIRTKIT_TIMING`) from the
    /// guest lifecycle and cache-push path record here, surfacing in the end-of-run
    /// breakdown instead of printing mid-build over the live dashboard.
    timings: Arc<Timings>,
    /// egress policy for the stage guests (no network / unrestricted / allowlist).
    net: crate::build::BuildNet,
    /// The current stage's own layer on top of `net`: what it declares, or a deny-all under
    /// `--build-net declared` where it declares nothing (`BuildNet::declared`). Set for every
    /// stage by `set_stage_guest`.
    declared: Option<crate::switch::Cap>,
    /// audit mode (`--build-audit-egress`): the shared channel every stage switch appends the
    /// external domains its RUNs resolve to, drained into the post-build summary. `None` =
    /// off, unless a placed job records its build (`record`). All workers share this one path.
    audit_log: Option<PathBuf>,
    /// The channel every stage switch publishes the bytes it forwarded to, which the build sums
    /// into its resource line: in the scratch, or in a placed job's record.
    bytes_log: PathBuf,
    /// What a placed job's stage switches need to record its denials (see `build::EgressRecord`).
    record: Option<crate::run::StageRecord>,
    /// source-stage ext4s available to attach read-only to this stage's guest, in the
    /// first-use order computed by the driver. A boot attaches only a budget-sized subset.
    sources: Vec<(String, PathBuf)>,
    /// source stage label → its guest device (e.g. `/dev/vdb`) for the current boot.
    source_dev: HashMap<String, String>,
    /// Give each stage guest a disk-backed `/tmp` scratch (the default) so a bulk RUN write
    /// (e.g. a large toolchain unpack) is bounded by disk rather than ½·guest-RAM. Cleared by
    /// `--build-tmp-tmpfs`, which reverts `/tmp` to a RAM tmpfs.
    tmp_disk_enabled: bool,
    /// The stage's disk-backed `/tmp` (only when `tmp_disk_enabled`), reused across source-batch
    /// reboots and removed at `stage_end`. It is outside the stage image, so it never enters
    /// snapshots/cache.
    tmp_disk: Option<PathBuf>,
    /// The stage's writable scratch disk backing `RUN --mount=type=bind,from=scratch,rw`,
    /// lazily provisioned on the first such RUN and then reused across source-batch reboots
    /// (removed at `stage_end`). Like `tmp_disk`, a separate device that never enters the
    /// stage snapshot.
    scratch_disk: Option<PathBuf>,
    /// The *current stage's* build-context dir, shared into its guest over virtiofs for
    /// `COPY` from the context (no `--from`). Set by `stage_sources` before the stage's
    /// first boot and consumed by the next `ensure_session`; `None` between stages.
    /// This per-stage handoff relies on the session-per-stage invariant (`stage_end`
    /// tears the guest down) — a session outliving its stage would keep a stale share.
    context: Option<PathBuf>,
    /// the in-flight cache push (run on a background thread) and the snapshot it reads.
    /// At most one runs at a time: it is spawned at the end of an instruction's `cache_save`
    /// and joined at the start of the next one — so the push (chunk + manifest + upload, the
    /// IO-bound bulk of cache-on overhead) overlaps the next instruction's RUN instead of
    /// serializing after it.
    inflight: Option<PushInflight>,
    /// terminal pushes handed off at `stage_end`, awaiting a fork's adoption or the build-wide
    /// drain. Shared across workers (the base executor holds the last reference). See
    /// [`PushPool`].
    pending: Arc<PushPool>,
    /// for a `FROM <stage>` fork, the parent stage whose terminal push this fork must join before
    /// its first diff push chains onto the parent's chunks. Consumed (once) by `parent_for_push`,
    /// so the join overlaps this fork's first RUN instead of blocking its start. `None` otherwise.
    fork_parent: Option<String>,
    /// monotonic counter for unique per-instruction snapshot filenames (several may exist
    /// at once: the live one plus the in-flight push's).
    push_seq: u64,
    /// stage label → immutable digest for the image the stage currently presents: its last
    /// pushed snapshot, or its restored or base image before the next push. Removed after a
    /// failed publish. A `FROM <stage>` fork pins it to reuse exact chunks despite concurrent
    /// updates to the mutable cache-key tag.
    /// Shared across workers (same happens-before as `images`).
    stage_last_digest: Arc<Mutex<HashMap<String, String>>>,
    /// the previous diff push's layer list (+ total size), kept in memory so the next
    /// instruction diffs against it without re-fetching+parsing the parent manifest from
    /// the registry every push. `None` at a stage's first instruction (it fetches once) and
    /// after a full push. Reset at stage boundaries.
    parent_layers: Option<(Vec<oci_client::manifest::OciDescriptor>, u64)>,
    /// where this stage's guest command output goes — set per stage by the driver to the
    /// progress reporter's stage sink. `Inherit` (the default) writes straight to stdout.
    output_sink: crate::guestexec::OutputSink,
    /// where this stage's registry pulls count their bytes — set per stage by the driver to
    /// the progress reporter's stage meter. `None` counts nothing.
    meter: Option<Arc<crate::registry::TransferMeter>>,
    /// build-wide cancellation, set per stage by the driver: the first stage failure
    /// cancels it, interrupting the RUN steps still executing in every other stage's guest
    /// so the build stops promptly instead of running the in-flight steps to completion.
    cancel: Option<CancellationToken>,
    /// stage label → the qcow2 overlay's cumulative allocated extents at the previous
    /// checkpoint. The next checkpoint diffs the current allocation against this to fold
    /// newly-allocated clusters into the delta — a ground-truth backstop for libkrun's dirty
    /// side-channel (a cluster cannot be written without the overlay allocating it, so this
    /// recovers writes the dirty set drops). Local + sequential (a stage's checkpoints run in
    /// order on one worker); cleared implicitly by rebuilding a stage from a fresh key.
    stage_prev_extents: HashMap<String, Vec<(u64, u64)>>,
    /// stage label → dirty-cluster ranges carried across mid-stage reboots since the last
    /// checkpoint. The block device's dirty set dies with its VM, but a source-batch reboot
    /// keeps the same qcow2 disk — so the set is drained just before each reboot and folded in
    /// here, and a checkpoint combines it with the live VM's set before resetting it. Without
    /// this the set would be per-VM-boot, and a checkpoint after a reboot would miss every write
    /// from before it.
    dirty_carry: HashMap<String, DirtySet>,
    /// stage label → the last content key `cache_save` pushed for it. `stage_end` re-pushes
    /// that key when the guest's shutdown changed the image, and refuses to touch any other.
    last_saved_key: HashMap<String, String>,
}

/// A background cache push's layers, total size, and manifest digest. The next instruction
/// diffs against the layers in memory; a `FROM <stage>` child pins the digest. Full pushes
/// also return layers because `push_ext4_diff` re-chunks the whole image.
type PushResult = ((Vec<oci_client::manifest::OciDescriptor>, u64), String);
type PushOutput = Result<PushResult>;

/// Capture the snapshot, writes and discards while frozen. After thaw, the background
/// push uploads writes as data and records discards as holes. For a sparse snapshot,
/// the last field lists the ranges the push may read.
type CapturedDelta = (
    PathBuf,
    Vec<(u64, u64)>,
    Vec<(u64, u64)>,
    Option<Vec<(u64, u64)>>,
);

struct PushInflight {
    handle: std::thread::JoinHandle<PushOutput>,
    /// Reflink, sparse copy or full copy. Cleanup after the push joins is best effort.
    snap: PathBuf,
    completed_stage: Option<CompletedStage>,
}

/// Recorded only after stage shutdown succeeds; a parked upload carries this until
/// its manifest exists. Failures affect reporting, not the cached snapshot itself.
struct CompletedStage {
    registry: crate::config::Registry,
    key: String,
}

impl CompletedStage {
    fn record(&self, digest: &str) {
        if let Err(e) = crate::registry::record_build_stage(&self.registry, &self.key, digest) {
            eprintln!(
                "virtkit: could not record completed stage {} ({e:#})",
                self.key
            );
        }
    }
}

/// Join a background push and turn upload errors or thread panics into messages. Cache
/// failures stay non-fatal: rebuilding an instruction is cheaper than aborting the run.
fn join_push(
    handle: std::thread::JoinHandle<PushOutput>,
    completed_stage: Option<CompletedStage>,
) -> Result<PushResult, String> {
    match handle.join() {
        Ok(Ok(out)) => {
            if let Some(stage) = completed_stage {
                stage.record(&out.1);
            }
            Ok(out)
        }
        Ok(Err(e)) => Err(format!("build async push failed ({e:#})")),
        Err(_) => Err("cache push thread panicked".to_string()),
    }
}

/// Terminal cache pushes handed off at `stage_end` and awaiting their join, keyed by stage
/// label. A stage's last push has no next instruction to overlap it, so rather than block the
/// worker on the upload the push lands here and the worker moves on to the next DAG stage. It
/// is joined either by a `FROM <stage>` fork that must diff against its chunks
/// ([`MicroVm::join_pending`]) or, for everything else, by this pool's `Drop` — the build-wide
/// barrier the process crosses before it exits so the cache is fully populated. Shared across
/// the parallel driver's per-stage workers; the base executor holds the last reference, so the
/// drain runs once, when it drops at build end (before the scratch dir is removed).
struct PushPool {
    inflight: Mutex<HashMap<String, PushSlot>>,
    /// [`MicroVm::lease`], on the blobs a push may still read under its snapshot: let go once
    /// the pool has drained.
    _lease: Arc<crate::registry::BuildLease>,
}

/// A parked push or its empty slot. The slot outlives an adopted push so its lock remains
/// a barrier for sibling stages.
type PushSlot = Arc<Mutex<Option<PushInflight>>>;

impl PushPool {
    fn new(lease: Arc<crate::registry::BuildLease>) -> PushPool {
        PushPool {
            inflight: Mutex::default(),
            _lease: lease,
        }
    }
    fn insert(&self, label: String, inf: PushInflight) {
        self.inflight
            .lock()
            .unwrap()
            .insert(label, Arc::new(Mutex::new(Some(inf))));
    }
    /// Return `label`'s permanent parked-push slot. The taker holds its lock through digest
    /// recording, so a fork arriving mid-upload waits for the superseding digest.
    fn slot(&self, label: &str) -> Option<PushSlot> {
        self.inflight.lock().unwrap().get(label).cloned()
    }
}

impl Drop for PushPool {
    /// Join every terminal push no fork already adopted, so the cache is fully populated before
    /// exit and every snapshot raw is freed before the scratch dir is removed. A failed push is
    /// non-fatal (its instruction is simply left uncached), matching the intra-stage push path.
    fn drop(&mut self) {
        for (_, slot) in self
            .inflight
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
        {
            // Recover poison rather than panic in `Drop`, which could abort during unwinding.
            // A panic changes neither whether the push remains nor whether it was taken.
            let Some(inf) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() else {
                continue;
            };
            if let Err(msg) = join_push(inf.handle, inf.completed_stage) {
                eprintln!("virtkit: {msg} — not cached");
            }
            let _ = std::fs::remove_file(&inf.snap);
        }
    }
}

/// How the agent re-invokes its own native mount/umount/copy helpers over the exec
/// channel: `/proc/self/exe` is the running agent binary in the forked child, so it
/// works even though the agent is no longer present anywhere in the image's rootfs.
const GUEST_AGENT: &str = "/proc/self/exe";

/// The byte ranges where `cur` differs from `prev`, examined only within `within`. Both are
/// overlay qcow2s, read natively through their backing chains. Every block is byte-compared,
/// so base-identical holes neither overlay wrote stay clean. The reassembly localizer uses
/// this logical diff to find where a pulled image differs from the live one.
fn content_diff(
    prev: &Path,
    cur: &Path,
    within: &[(u64, u64)],
    dirs: &ChunkDirs,
) -> Result<Vec<(u64, u64)>> {
    let mut a = crate::qcow2::Qcow2::open_held(prev, dirs)?;
    let mut b = crate::qcow2::Qcow2::open_held(cur, dirs)?;
    const BLK: usize = 256 * 1024; // comparison + dirty-extent granularity
    let mut ba = vec![0u8; BLK];
    let mut bb = vec![0u8; BLK];
    let mut out: Vec<(u64, u64)> = Vec::new();
    for &(off, len) in within {
        let mut pos = off;
        let end = off + len;
        while pos < end {
            let n = ((end - pos) as usize).min(BLK);
            a.read_at(pos, &mut ba[..n])?;
            b.read_at(pos, &mut bb[..n])?;
            if ba[..n] != bb[..n] {
                // coalesce with the previous extent when contiguous.
                match out.last_mut() {
                    Some(last) if last.0 + last.1 == pos => last.1 += n as u64,
                    _ => out.push((pos, n as u64)),
                }
            }
            pos += n as u64;
        }
    }
    Ok(out)
}

/// Return the ranges the diff push reads, or `None` for a full snapshot.
/// `--debug` flattens the snapshot, and a parentless push re-chunks the whole chain.
///
/// Fall back to a full snapshot on invalid placement so the push handles it as before.
/// An unparseable placement fails the push and leaves the step uncached. The push
/// reuses an untouched chunk even if its range overflows.
fn snapshot_reads(
    debug: bool,
    parent_layers: &[oci_client::manifest::OciDescriptor],
    delta: &[(u64, u64)],
    holes: &[(u64, u64)],
) -> Option<Vec<(u64, u64)>> {
    if debug {
        return None;
    }
    crate::registry::diff_push_reads(parent_layers, delta, holes)
        .ok()
        .flatten()
}

/// Whether `[off, off+len)` intersects any of `ranges` (used to test a differing extent
/// against the drained dirty set — a difference disjoint from every dirty range is a
/// cluster the capture failed to mark).
fn any_overlap(ranges: &[(u64, u64)], off: u64, len: u64) -> bool {
    let end = off + len;
    ranges.iter().any(|&(o, l)| o < end && off < o + l)
}

/// Sort `(offset, len)` extents by offset and coalesce touching/overlapping ones into a
/// canonical minimal list. Empty extents are dropped.
fn coalesce_ranges(mut r: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    r.retain(|&(_, l)| l > 0);
    r.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(r.len());
    for (o, l) in r {
        match out.last_mut() {
            Some(last) if o <= last.0 + last.1 => last.1 = (last.0 + last.1).max(o + l) - last.0,
            _ => out.push((o, l)),
        }
    }
    out
}

/// The parts of `a` present in both `a` and `b`. Used to clamp the dirty set to the snapshot's
/// allocated clusters before pushing — the block device may report a written offset that has
/// since been deallocated (trimmed), which the qcow2 no longer holds; pushing it would read a
/// cluster that isn't there.
fn intersect_ranges(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    subtract_ranges(a, &subtract_ranges(a, b))
}

/// The parts of `a` not covered by `b` (both coalesced first). Used to isolate the clusters
/// the dirty set missed (`a` = newly-allocated, `b` = drained dirty).
fn subtract_ranges(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let a = coalesce_ranges(a.to_vec());
    let b = coalesce_ranges(b.to_vec());
    let mut out = Vec::new();
    let mut bi = 0;
    for (mut pos, len) in a {
        let end = pos + len;
        // advance past b-ranges entirely left of `pos`
        while bi < b.len() && b[bi].0 + b[bi].1 <= pos {
            bi += 1;
        }
        let mut j = bi;
        while pos < end {
            if j >= b.len() || b[j].0 >= end {
                out.push((pos, end - pos));
                break;
            }
            if b[j].0 > pos {
                out.push((pos, b[j].0 - pos));
            }
            pos = pos.max(b[j].0 + b[j].1);
            j += 1;
        }
    }
    out
}

/// A checkpoint's mutated clusters split by last operation: `(written, discarded)` byte ranges.
type DirtySet = (Vec<(u64, u64)>, Vec<(u64, u64)>);

/// Fold two `(written, discarded)` sets into one with written-wins semantics: a cluster written
/// in either is written (read whole from the overlay), and a cluster is discarded only if it was
/// discarded somewhere and written nowhere. Used to accumulate the set carried across mid-stage
/// reboots and to fold that carry into the live drain at the checkpoint. Written-wins (not
/// last-op-wins) because the sets are cluster-granular: a cluster both written and discarded was
/// only partly freed, so holing it would drop the live sub-part.
fn merge_dirty(base: DirtySet, newer: DirtySet) -> DirtySet {
    let (bw, bd) = base;
    let (nw, nd) = newer;
    let written = coalesce_ranges([bw, nw].concat());
    let discarded = subtract_ranges(&coalesce_ranges([bd, nd].concat()), &written);
    (written, discarded)
}

/// Build a shutdown delta from the finished image's extents (`data`/`zero`), the pinned
/// parent's extents (`prev`), and the drained dirty log (`written`/`discarded`). The result
/// contains live written clusters as data and freed clusters as holes. `Err(missed)` identifies
/// allocations absent from the log; the caller must republish the whole image because the delta
/// cannot describe those writes.
///
/// `dirty` is `written ∩ data`; zero extents add nothing because this path has no carried
/// writes. A cluster written and then freed is `discarded`, so it becomes a hole that clears
/// stale parent bytes. Subtracting `dirty` from the holes keeps the sets disjoint as
/// `push_ext4_diff` requires.
fn cleanup_delta(
    data: &[(u64, u64)],
    zero: &[(u64, u64)],
    prev: &[(u64, u64)],
    written: &[(u64, u64)],
    discarded: &[(u64, u64)],
) -> std::result::Result<DirtySet, Vec<(u64, u64)>> {
    // Every cluster the image allocated since the parent must appear in the drained set: a
    // write cannot reach the disk without allocating its cluster. One that does not is a
    // write the log dropped, and a delta built from it would cache bytes the image lacks.
    let cumulative = coalesce_ranges([data.to_vec(), zero.to_vec()].concat());
    let touched = coalesce_ranges([written.to_vec(), discarded.to_vec()].concat());
    let missed = subtract_ranges(&subtract_ranges(&cumulative, prev), &touched);
    if !missed.is_empty() {
        return Err(missed);
    }
    let dirty = intersect_ranges(written, data);
    let holes = subtract_ranges(discarded, &dirty);
    Ok((dirty, holes))
}

/// The Linux disk name for the `n`th virtio-blk device (0 = `vda`, 25 = `vdz`,
/// 26 = `vdaa`, …) — matches the kernel's `disk_name` enumeration order.
pub fn vd_name(n: usize) -> String {
    let mut n = n + 1;
    let mut s = String::new();
    while n > 0 {
        n -= 1;
        s.insert(0, (b'a' + (n % 26) as u8) as char);
        n /= 26;
    }
    format!("vd{s}")
}

/// `/dev` path for the `index`-th source disk. Sources follow the rootfs (`vda`), so they
/// start at `vdb`; with `vk build --disk` the caller's target disk takes `vdb` and sources
/// shift one later to `vdc+`. Must stay in step with `boot_session`'s disk ordering.
fn source_dev_path(index: usize, has_out_disk: bool) -> String {
    let src_base = 1 + has_out_disk as usize;
    format!("/dev/{}", vd_name(index + src_base))
}

/// Cache repo (under the registry's repo prefix) holding the instruction snapshots and
/// the base filesystems they chain from. Named for what it is, not for how it is keyed:
/// it is what `vk registry status` and a shared registry's listings show.
const CACHE_REPO: &str = vk_registry::BUILD_CACHE_REPO;

/// Source-disk budget for a build guest. libkrun has 31 usable PCI bus 0 slots (slot 0 is
/// the host bridge), replacing the old MMIO/INTx IOAPIC limit. Six fixed devices (rootfs,
/// context-fs, vsock, console, rng, and balloon), one reserved scratch slot (`/tmp` or
/// `--mount=from=scratch`), one switch-NIC slot and the kernel's module disk leave 22.
/// Reserve those slots regardless of scratch/network use or backend so the budget stays
/// constant. A boot with both `/tmp` and scratch disks subtracts one in
/// `ensure_session_with`.
/// Batching and rebooting handle instructions whose sources still exceed the budget.
const MAX_SOURCE_DISKS: usize = 22;

/// Pick the source disks for one guest boot (at most `max`). The common case is a forward
/// scan through source stages: boot sources 0..max, then the next window, and so on. If one
/// instruction needs scattered sources, keep all of them and fill whatever space remains.
fn select_source_batch(
    sources: &[(String, PathBuf)],
    needed: &[&str],
    stage: &str,
    max: usize,
) -> Result<Vec<(String, PathBuf)>> {
    let mut needed_unique: Vec<&str> = Vec::new();
    for label in needed {
        if !needed_unique.contains(label) {
            needed_unique.push(*label);
        }
    }
    if needed_unique.len() > max {
        bail!(
            "stage {stage} needs {} sources in a single instruction, but this VMM can attach at most {max} sources per boot: {}",
            needed_unique.len(),
            needed_unique.join(", ")
        );
    }

    let mut needed_positions = Vec::new();
    for label in &needed_unique {
        let pos = sources
            .iter()
            .position(|(source_label, _)| source_label.as_str() == *label)
            .with_context(|| {
                format!("internal: source {label:?} needed by stage {stage:?} was not declared")
            })?;
        needed_positions.push(pos);
    }

    let mut subset: Vec<(String, PathBuf)> = Vec::new();
    let add = |subset: &mut Vec<(String, PathBuf)>, source: &(String, PathBuf)| {
        if subset.iter().all(|(label, _)| label != &source.0) {
            subset.push((source.0.clone(), source.1.clone()));
        }
    };

    if needed_positions.is_empty() {
        for source in sources.iter().take(max) {
            add(&mut subset, source);
        }
        return Ok(subset);
    }

    let start = *needed_positions.iter().min().expect("not empty");
    for source in sources.iter().skip(start).take(max) {
        add(&mut subset, source);
    }
    if needed_unique
        .iter()
        .all(|needed| subset.iter().any(|(label, _)| label.as_str() == *needed))
    {
        return Ok(subset);
    }

    subset.clear();
    for source in sources {
        if needed_unique.contains(&source.0.as_str()) {
            add(&mut subset, source);
        }
    }
    for source in sources.iter().skip(start).chain(sources.iter().take(start)) {
        if subset.len() >= max {
            break;
        }
        add(&mut subset, source);
    }
    Ok(subset)
}

/// The label an external image is attached under, as a `--from=<image>` source. The `image/`
/// prefix shares the backend's label namespace with the build stages without colliding: a
/// stage's label is `<stage>` or `<unit>:<stage>`, a compose service name is a DNS label, and
/// `Plan::check_reserved_names` rejects a `/` in a Dockerfile `AS` name — which the parser
/// itself would otherwise accept. One of two stages of one name is `stage<index>/<stage>`.
pub fn image_source_label(image: &str) -> String {
    format!("image/{image}")
}

/// Label prefix marking a source as a named build context, so a COPY from one can be told from
/// a stage's (bare label) or an image's ([`image_source_label`]) — see [`is_context_source`].
const CONTEXT_LABEL_PREFIX: &str = "context/";

/// The label a named build context is attached under, as a `--from=<name>` source. Collision-free
/// against a stage label for the same reason [`image_source_label`] is, and against an image
/// source because the two differ in their first path component.
pub fn context_source_label(name: &str) -> String {
    format!("{CONTEXT_LABEL_PREFIX}{name}")
}

/// Is this source a named build context — a host directory attached read-only — rather than a
/// build stage (bare label) or an external image? A COPY from one is a context COPY, so it
/// honours the directory's `.dockerignore`.
fn is_context_source(fs: &Rootfs) -> bool {
    fs.label.starts_with(CONTEXT_LABEL_PREFIX)
}

/// A filesystem-safe name for a rootfs label — path separators and `:` flattened to `_`, plus
/// a short digest of the original whenever that flattening was lossy. Every scratch file and
/// guest mountpoint a label names goes through here, so the disambiguation has to be part of
/// the slug rather than the caller's business: an image source's label carries a registry ref,
/// and `image/a/b` and `image/a_b` would otherwise share one ext4 and one mountpoint.
fn label_slug(label: &str) -> String {
    let flat = label.replace(['/', '\\', ':'], "_");
    if flat == label {
        return flat;
    }
    // 48 bits of sha256(label) restores what the flattening lost. Hashed here rather than
    // reusing a cache tag, so a change to that tag's format cannot rename every scratch file.
    use sha2::{Digest, Sha256};
    let mut short = String::new();
    for b in Sha256::digest(label.as_bytes()).iter().take(6) {
        short.push_str(&format!("{b:02x}"));
    }
    format!("{flat}-{short}")
}

/// Cache key for a base image's materialized ext4 — an [`Ns::Base`] key over the `FROM`
/// reference — living in the same `CACHE_REPO` as the instruction snapshots.
///
/// Salted with the same `CACHE_KEY_VERSION` as `build.rs`'s `hash_key`, so bumping it
/// invalidates base entries too, and namespaced by the same mechanism: the input here is
/// the very string `hash_key` builds a stage's chain root from, so it is `Ns`'s label —
/// folded into both hashes — that keeps the two apart, not the prefix alone.
pub(super) fn base_cache_key(image: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(super::CACHE_KEY_VERSION.to_string().as_bytes());
    h.update(b"\n");
    h.update(Ns::Base.label().as_bytes());
    h.update(b"\n");
    h.update(b"FROM image ");
    h.update(image.as_bytes());
    Ns::Base.key(&super::hex(&h.finalize()))
}

/// Key a `FROM` image by its reference and resolved manifest digest, or by the reference
/// alone if resolution fails.
fn base_image_key(image: &str, digest: Option<&str>) -> String {
    match digest {
        Some(d) => base_cache_key(&format!("{image}@{d}")),
        None => base_cache_key(image),
    }
}

/// Compute the build cache key for `name[:tag]@sha256:…` without querying the registry.
/// Reject unpinned references because their keys depend on tag resolution at build time.
pub fn pinned_base_key(image: &str) -> Result<String> {
    let reference: oci_client::Reference = image
        .parse()
        .with_context(|| format!("parsing OCI reference {image:?}"))?;
    let Some(digest) = reference.digest() else {
        bail!("{image} carries no digest (want IMAGE@sha256:…)");
    };
    Ok(base_image_key(image, Some(digest)))
}

/// The host's logical CPU count (fallback 4) — what [`BuildCpus::Shared`] shares out.
pub fn host_cpus() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4)
}

/// The most vCPUs a stage gets from a shared budget, however few stages run beside it.
const SHARED_CPUS_MAX: u32 = 4;

/// The fewest vCPUs a stage gets from a shared budget, however many stages run beside it
/// (a host with fewer CPUs than this gives what it has).
const SHARED_CPUS_MIN: u32 = 2;

/// The build-wide per-stage vCPU default (`[build] cpus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildCpus {
    /// A configured count, given to every stage as-is.
    Fixed(u32),
    /// Unset: the host's CPUs, shared out among the stages holding a build slot when each
    /// is admitted. A stage that boots alone gets [`SHARED_CPUS_MAX`] of them; one that
    /// boots beside five others gets a sixth (never under [`SHARED_CPUS_MIN`]). vCPUs
    /// are not free: each one costs the guest kernel boot time, and every idle one still
    /// costs the host exits and IPIs — several times over under nested virtualization
    /// (WSL2, a VM host) — so a build of many small stages ran measurably slower with
    /// every guest at the host's full count than with a couple of vCPUs each, while a
    /// lone compile stage still wants a few — and past four the return on a build's
    /// mostly single-threaded steps is small next to what the vCPUs cost.
    Shared { host: u32 },
}

impl BuildCpus {
    /// The vCPUs for a stage admitted while `active` stages (itself included) hold a slot.
    pub fn for_active(self, active: usize) -> u32 {
        match self {
            BuildCpus::Fixed(n) => n,
            BuildCpus::Shared { host } => {
                let (floor, cap) = Self::shared_bounds(host);
                host.max(1).div_ceil(active.max(1) as u32).clamp(floor, cap)
            }
        }
    }

    /// The `(floor, cap)` a shared stage's vCPUs land between on this host: the cap is
    /// [`SHARED_CPUS_MAX`], or the whole host when smaller; the floor is [`SHARED_CPUS_MIN`],
    /// or the cap when the host is smaller still.
    fn shared_bounds(host: u32) -> (u32, u32) {
        let cap = host.clamp(1, SHARED_CPUS_MAX);
        (SHARED_CPUS_MIN.min(cap), cap)
    }
}

impl std::fmt::Display for BuildCpus {
    /// `8` for a fixed count; `2..4 (shared)` for a host whose CPUs are shared out — the
    /// vCPUs a stage lands between, or one number when the two coincide on a small host.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            BuildCpus::Fixed(n) => write!(f, "{n}"),
            BuildCpus::Shared { host } => match Self::shared_bounds(host) {
                (floor, cap) if floor == cap => write!(f, "{cap} (shared)"),
                (floor, cap) => write!(f, "{floor}..{cap} (shared)"),
            },
        }
    }
}

/// Per-stage build guest vCPUs: the configured `[build] cpus` verbatim when it is `>= 1`
/// (an explicit request is honoured uncapped); unset shares `host` out among the stages
/// running at once ([`BuildCpus::Shared`]).
pub fn resolve_build_cpus(cfg: Option<u32>, host: u32) -> BuildCpus {
    match cfg.filter(|&n| n >= 1) {
        Some(n) => BuildCpus::Fixed(n),
        None => BuildCpus::Shared { host },
    }
}

/// Per-stage build guest RAM: the configured `[build] mem` (trimmed, non-blank) else 4G —
/// headroom for the parallel compile/link processes a high-vCPU stage spawns. Raising it
/// lowers the RAM-derived job count (`resolve_build_jobs`), trading stage concurrency for
/// per-stage throughput. Passed to the VMM as-is, like `--mem`.
pub fn resolve_build_mem(cfg: Option<&str>) -> String {
    cfg.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
        .unwrap_or_else(|| "4G".into())
}

impl MicroVm {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kernel: PathBuf,
        agent: PathBuf,
        scratch: PathBuf,
        cpus: BuildCpus,
        mem: String,
        cache: Option<crate::config::Registry>,
        net: crate::build::BuildNet,
        debug: bool,
        tmp_disk_enabled: bool,
        audit_log: Option<PathBuf>,
        bytes_log: PathBuf,
        record: Option<crate::run::StageRecord>,
        timings: Arc<Timings>,
    ) -> Self {
        let lease = Arc::<crate::registry::BuildLease>::default();
        MicroVm {
            kernel,
            agent,
            scratch,
            build_cpus: cpus,
            build_mem: mem.clone(),
            cpus: cpus.for_active(1),
            cpus_pinned: false,
            mem,
            boot_timeout_secs: 120,
            debug,
            cache,
            base_registry: None,
            images: Arc::new(Mutex::new(HashMap::new())),
            image_locks: Arc::new(Mutex::new(HashMap::new())),
            lease: Arc::clone(&lease),
            chunk_dirs: Arc::default(),
            session: None,
            stage_image_kernel: false,
            image_kernel_boot: None,
            out_disk: None,
            uncacheable_keys: std::collections::HashSet::new(),
            parent_digest: None,
            timings,
            declared: net.declared(None),
            net,
            audit_log,
            bytes_log,
            record,
            sources: Vec::new(),
            source_dev: HashMap::new(),
            tmp_disk_enabled,
            tmp_disk: None,
            scratch_disk: None,
            context: None,
            inflight: None,
            pending: Arc::new(PushPool::new(lease)),
            fork_parent: None,
            push_seq: 0,
            stage_last_digest: Arc::new(Mutex::new(HashMap::new())),
            parent_layers: None,
            output_sink: crate::guestexec::OutputSink::Inherit,
            meter: None,
            cancel: None,
            stage_prev_extents: HashMap::new(),
            dirty_carry: HashMap::new(),
            last_saved_key: HashMap::new(),
        }
    }

    /// Attach a caller-owned raw disk as `/dev/vdb` to this worker's RUN guests
    /// (`vk build --disk`). The driver calls this only on the target stage's worker, so
    /// exactly one stage writes the disk (no concurrent rw sharing).
    pub fn set_out_disk(&mut self, path: Option<PathBuf>) {
        self.out_disk = path;
    }

    /// Mark these instruction keys non-cacheable (never restored or saved) — the
    /// `--disk` target stage's steps, so its disk-writing RUNs always run. The driver
    /// sets this on the cache probe and the target stage's worker.
    pub fn set_uncacheable(&mut self, keys: std::collections::HashSet<String>) {
        self.uncacheable_keys = keys;
    }

    /// This executor's guest RAM in MiB — the build-wide default, or the current stage's own
    /// size once `set_stage_guest` has applied its `# vk: mem=…`. What the host-memory gate
    /// charges the stage. `2048` when `mem` cannot be parsed.
    pub fn mem_mib(&self) -> u64 {
        crate::run::parse_mem_mib(&self.mem).unwrap_or(2048)
    }

    /// The build-wide vCPU default every stage without a hint of its own starts from.
    pub fn build_cpus(&self) -> BuildCpus {
        self.build_cpus
    }

    /// Each stage guest's memory as passed to the VMM (`4G`) — the build-wide default, which
    /// a stage's own `# vk: mem=…` overrides. [`Self::mem_mib`] is the same figure parsed.
    pub fn mem(&self) -> &str {
        &self.mem
    }

    /// Ask the live guest for peak demand and kernel OOM kills. Peak demand excludes faulted
    /// page cache, which inflates host-side VMM memory figures.
    ///
    /// Both bounded, best-effort queries run on both teardown paths. An old or unresponsive
    /// agent leaves the stage unmeasured instead of reporting zero. Fetch OOM kills even when
    /// the memory-mark query fails because memory pressure can prevent that first response.
    fn record_stage_usage(&self, label: &str, session: &crate::run::VmSession) {
        let t = std::time::Instant::now();
        let (out, sink) = crate::guestexec::stdout_capture();
        let argv = [GUEST_AGENT.to_string(), "memmark".to_string()];
        // Construct the timeout after entering the shared runtime; `run_dag` stage workers have
        // no Tokio context in which to create it.
        let asked = block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                session.exec(&argv, None, &sink),
            )
            .await
        });
        self.timings.probe("stage.memmark", t.elapsed());
        if matches!(asked, Ok(Ok(0)))
            && let Ok(buf) = out.lock()
        {
            // Discard the guest's MemTotal: hints target the slightly larger host-assigned
            // size. Requiring both figures still rejects a half-written mark.
            if let Some((peak, _)) = crate::guestexec::parse_mark(&buf) {
                self.timings
                    .record_mem(label, peak, self.mem_mib().saturating_mul(1024 * 1024));
            }
        }
        // Fetch kills independently because memory pressure can prevent the mark response.
        let t = std::time::Instant::now();
        let kills = block_on(session.oomkills());
        self.timings.probe("stage.oomkills", t.elapsed());
        if let Some(kills) = kills {
            self.timings.record_oom(label, kills);
        }
    }

    /// A fresh per-stage worker that shares this executor's cross-stage state (the
    /// `images` / `stage_last_digest` maps and the cache registry) but
    /// starts with an empty per-stage working set (no session, sources, or in-flight
    /// push). The parallel driver builds each concurrent stage on its own worker, so the
    /// per-stage guest and cache-push bookkeeping never alias across threads; those maps and
    /// the process-wide digest memo ([`base_digest`]) are the only synchronization points.
    /// Config (kernel/agent/net/…) is cheap to clone per worker.
    /// Pull the `FROM` images on `registry`'s host with its credential ([`base_creds`]).
    pub fn with_base_registry(mut self, registry: Option<crate::config::Registry>) -> MicroVm {
        self.base_registry = registry;
        self
    }

    pub fn worker(&self) -> MicroVm {
        MicroVm {
            kernel: self.kernel.clone(),
            agent: self.agent.clone(),
            scratch: self.scratch.clone(),
            cpus: self.cpus,
            mem: self.mem.clone(),
            cpus_pinned: self.cpus_pinned,
            build_cpus: self.build_cpus,
            build_mem: self.build_mem.clone(),
            boot_timeout_secs: self.boot_timeout_secs,
            debug: self.debug,
            cache: self.cache.clone(),
            base_registry: self.base_registry.clone(),
            images: Arc::clone(&self.images),
            image_locks: Arc::clone(&self.image_locks),
            lease: Arc::clone(&self.lease),
            chunk_dirs: Arc::clone(&self.chunk_dirs),
            stage_last_digest: Arc::clone(&self.stage_last_digest),
            timings: Arc::clone(&self.timings),
            net: self.net.clone(),
            declared: self.net.declared(None),
            audit_log: self.audit_log.clone(),
            bytes_log: self.bytes_log.clone(),
            record: self.record.clone(),
            session: None,
            stage_image_kernel: false,
            image_kernel_boot: None,
            // Set by the driver on the target stage's worker only (`set_out_disk` /
            // `set_uncacheable`); a fresh worker inherits neither.
            out_disk: None,
            uncacheable_keys: std::collections::HashSet::new(),
            parent_digest: None,
            sources: Vec::new(),
            source_dev: HashMap::new(),
            tmp_disk_enabled: self.tmp_disk_enabled,
            tmp_disk: None,
            scratch_disk: None,
            context: None,
            inflight: None,
            pending: Arc::clone(&self.pending),
            fork_parent: None,
            push_seq: 0,
            parent_layers: None,
            // A fresh worker inherits nothing; the driver sets the stage's sink before
            // its instructions run.
            output_sink: crate::guestexec::OutputSink::Inherit,
            meter: None,
            // Set per stage by the driver (`build_stage`), before its instructions run.
            cancel: None,
            stage_prev_extents: HashMap::new(),
            dirty_carry: HashMap::new(),
            last_saved_key: HashMap::new(),
        }
    }

    /// Boot this stage's guest with every `needed` source label attached. When the live
    /// guest has the right source batch, reuse it; otherwise quiesce it and reboot the
    /// same stage image with a new read-only source subset. Reuse is scoped to the current
    /// instruction's sources only — it does not anticipate the next one, so a stage that
    /// alternates sources across the batch boundary reboots on each instruction.
    fn ensure_session_with(
        &mut self,
        fs: &Rootfs,
        needed: &[&str],
        needs_scratch: bool,
    ) -> Result<()> {
        let have_scratch = self
            .session
            .as_ref()
            .is_some_and(|s| s.scratch_dev().is_some());
        if self.session.is_some()
            && needed
                .iter()
                .all(|label| self.source_dev.contains_key(*label))
            && (!needs_scratch || have_scratch)
        {
            return Ok(());
        }

        // Ephemeral scratch devices this boot attaches: the `/tmp` disk (default; off under
        // --build-tmp-tmpfs) and
        // the `--mount=from=scratch` disk (once provisioned, kept attached for the rest of the
        // stage so it survives source-batch reboots). One scratch slot is already in the source
        // budget; a boot carrying *both* disks costs one extra, so drop the source budget then.
        let want_tmp = self.tmp_disk_enabled;
        let want_scratch = needs_scratch || self.scratch_disk.is_some();
        // `vk build --disk` attaches one more rw device (the target disk at /dev/vdb), so it
        // costs a source slot too. One scratch slot is already in the source budget.
        let want_out_disk = self.out_disk.is_some();
        let extra =
            (want_tmp as usize + want_scratch as usize + want_out_disk as usize).saturating_sub(1);
        let max_sources = MAX_SOURCE_DISKS - extra;

        let subset = select_source_batch(&self.sources, needed, &fs.label, max_sources)?;
        if let Some(mut session) = self.session.take() {
            // Read the mark before the final filesystem freeze while guest exec still works.
            self.record_stage_usage(&fs.label, &session);
            // Carry this VM's dirty set across the reboot before it dies with the VM: the disk
            // persists, so a checkpoint after the reboot must still see writes from before it.
            // As at stage end, drain after the guest's shutdown steps so the set includes
            // cleanup writes and any page-cache writes that reached the device. The next VMM
            // cannot report a write this one lost.
            let t_fin = std::time::Instant::now();
            block_on(session.quiesce_for_shutdown());
            let drained = session.drain_dirty();
            let finished = block_on(session.finish());
            self.timings.probe("reboot.finish", t_fin.elapsed());
            match drained {
                Ok(newer) => {
                    let carry = self.dirty_carry.entry(fs.label.clone()).or_default();
                    *carry = merge_dirty(std::mem::take(carry), newer);
                }
                // Report the lost write first if shutdown also fails.
                Err(e) if e.is::<crate::run::LostGuestWrite>() => return Err(e),
                Err(e) => {
                    eprintln!("virtkit: carrying the dirty set across a reboot failed ({e:#})")
                }
            }
            finished?;
            self.source_dev.clear();
        }

        let ext4 = self.stage_image(fs)?;
        let context = self
            .context
            .clone()
            .context("internal: stage booted before stage_sources set its context")?;
        // Disk-backed /tmp unless the build opted out (--build-tmp-tmpfs), in which case the
        // guest uses a RAM tmpfs /tmp. The disk is provisioned once per stage and reused across
        // its source-batch reboots (removed at stage_end), so it survives the reboots yet never
        // enters the stage snapshot.
        let tmp_disk = if want_tmp {
            Some(match &self.tmp_disk {
                Some(path) => path.clone(),
                None => {
                    let path = crate::run::build_tmp_disk(&ext4)?;
                    self.tmp_disk = Some(path.clone());
                    path
                }
            })
        } else {
            None
        };
        // Writable scratch disk for `RUN --mount=from=scratch,rw`: same lazy, once-per-stage
        // provisioning as the /tmp disk. Once created it stays attached across reboots.
        let scratch_disk = if want_scratch {
            Some(match &self.scratch_disk {
                Some(path) => path.clone(),
                None => {
                    let path = crate::run::build_scratch_disk(&ext4)?;
                    self.scratch_disk = Some(path.clone());
                    path
                }
            })
        } else {
            None
        };
        let source_paths: Vec<PathBuf> = subset.iter().map(|(_, path)| path.clone()).collect();
        // `FROM --kernel=image`: boot this stage's RUNs on the base image's own kernel.
        // Extract it once (flatten the stage rootfs to raw so fullvm can read the ext4,
        // then fullvm::prepare) and reuse the (kernel, preinit initramfs) across reboots.
        if self.stage_image_kernel && self.image_kernel_boot.is_none() {
            let work = self
                .scratch
                .join(format!("imgkernel-{}", label_slug(&fs.label)));
            std::fs::create_dir_all(&work)?;
            let raw = work.join("rootfs.raw");
            crate::qcow2::flatten_to_raw(&ext4, &raw, &self.held_dirs()).with_context(|| {
                format!(
                    "--kernel=image: flattening {} to read its kernel",
                    ext4.display()
                )
            })?;
            let boot = crate::fullvm::prepare(
                &raw,
                &self.agent,
                &work.join("vmlinuz"),
                &work.join("initramfs.cpio"),
                None,
                &crate::run::KernelSource::IMAGE,
                &self.kernel,
                &[],
            )
            .context(
                "--kernel=image: extracting the base image's kernel — the base must install \
                 a kernel (e.g. in a prior stage)",
            )?;
            let _ = std::fs::remove_file(&raw);
            // Every stage boot shares the build context over virtio-fs, even if no step reads it.
            if let Some(release) = &boot.no_virtiofs {
                bail!(
                    "--kernel=image: {}, so the build context cannot be mounted: install a \
                     kernel with virtio-fs in the base, or drop --kernel=image",
                    crate::fullvm::lacks_virtiofs(release)
                );
            }
            self.image_kernel_boot = Some(boot);
        }
        let image_kernel = self
            .image_kernel_boot
            .as_ref()
            .map(|b| (b.kernel.as_path(), b.initramfs.as_path()));
        let chunk_dirs = self.held_dirs();
        let s = block_on(crate::run::boot_session(
            &self.kernel,
            &self.agent,
            &ext4,
            &self.net,
            self.declared.as_ref(),
            self.cpus,
            &self.mem,
            self.boot_timeout_secs,
            &source_paths,
            chunk_dirs,
            Some(&context),
            tmp_disk.as_deref(),
            scratch_disk.as_deref(),
            image_kernel,
            self.out_disk.as_deref(),
            self.audit_log.as_deref(),
            Some(&self.bytes_log),
            self.record.as_ref(),
            self.cancel.clone(),
            &self.timings,
        ))?;
        let has_out_disk = self.out_disk.is_some();
        self.source_dev = subset
            .iter()
            .enumerate()
            .map(|(i, (label, _))| (label.clone(), source_dev_path(i, has_out_disk)))
            .collect();
        self.session = Some(s);
        Ok(())
    }
    /// `--debug`: verify a lazily restored `.vk_ro_img` view — the chunks it names, reassembled
    /// through the host-side reader — as [`Self::verify_ext4`] does for a freshly built ext4.
    /// Writes a throwaway raw (the whole point of the lazy path is not to, so this is
    /// `--debug`-only) and discards it. No-op unless `--debug` is set.
    ///
    /// What it covers is the manifest and the chunks behind it, not libkrun's own reader of them
    /// (`LazyChunkStorage`), which only a booted guest exercises. The eager reassembly is
    /// checked by [`Self::verify_reassembly`].
    fn verify_lazy_view(&self, view: &Path, context: &str) -> Result<()> {
        if !self.debug {
            return Ok(());
        }
        // Only ever called on what a lazy restore just wrote. Anything else — wrong name, or the
        // right name over bytes that are not a manifest — would be copied through verbatim and
        // reach `e2fsck` as "not an ext4", which is a skip, which is a pass. Check both.
        let ext = crate::registry::VK_RO_IMG_EXT;
        let named = view.extension() == Some(std::ffi::OsStr::new(ext));
        let f = std::fs::File::open(view).with_context(|| format!("opening {}", view.display()))?;
        if !named || crate::qcow2::sniff_kind(&f) != crate::qcow2::ImageKind::Lazy {
            bail!("--debug: {} is not a .{ext} view", view.display());
        }
        drop(f);
        let raw = view.with_extension("fsck-view.raw");
        let materialized = crate::qcow2::materialize_to_raw(view, &raw, &self.held_dirs())
            .with_context(|| format!("reassembling {} for the --debug ext4 check", view.display()));
        if materialized.is_err() {
            // A partially-written raw may linger even on failure; do not leak it.
            let _ = std::fs::remove_file(&raw);
        }
        materialized?;
        let r = self.verify_ext4(&raw, context);
        let _ = std::fs::remove_file(&raw); // best-effort: the raw is scratch for the check
        r
    }

    /// The directories the build's lazy views were made over, to read an image that may stand
    /// on one: the store at the path a view names may be another since.
    fn held_dirs(&self) -> ChunkDirs {
        self.chunk_dirs.lock().unwrap().clone()
    }

    /// `--debug`: run `e2fsck` on a raw ext4 as it crosses the cache boundary. A clean fs
    /// (or an inconclusive skip — e2fsck absent) passes; genuine corruption fails the build
    /// with `context` naming where it was caught, so a bad snapshot never silently becomes a
    /// corrupt image or an EUCLEAN mid-build. No-op unless `--debug` is set.
    fn verify_ext4(&self, image: &Path, context: &str) -> Result<()> {
        if !self.debug {
            return Ok(());
        }
        match crate::ext4::fsck(image) {
            crate::ext4::FsckResult::Clean => Ok(()),
            crate::ext4::FsckResult::Skipped(why) => {
                eprintln!("virtkit: --debug: ext4 check of {context} skipped ({why})");
                Ok(())
            }
            crate::ext4::FsckResult::Corrupt(report) => bail!(
                "--debug: {context} is a corrupt ext4 (e2fsck):\n{report}\n\
                 this snapshot must not be used; evict it from the cache and rebuild"
            ),
        }
    }
    /// `--debug`: verify a snapshot qcow2 that is about to be uploaded to the cache. The
    /// capture is synchronous (only the upload is async), so a corrupt snapshot fails the
    /// build here and now — it must not ship in the image or poison the cache for a later
    /// build. Flattens to a throwaway raw for `e2fsck`, then discards it. No-op unless
    /// `--debug` is set.
    fn verify_snapshot(&self, snap: &Path, context: &str) -> Result<()> {
        if !self.debug {
            return Ok(());
        }
        let raw = snap.with_extension("fsck.raw");
        let flattened = crate::qcow2::flatten_to_raw(snap, &raw, &self.held_dirs())
            .with_context(|| format!("flattening {} for the --debug ext4 check", snap.display()));
        if flattened.is_err() {
            // A partially-written raw may linger even on failure; do not leak it.
            let _ = std::fs::remove_file(&raw);
        }
        flattened?;
        let r = self.verify_ext4(&raw, context);
        let _ = std::fs::remove_file(&raw);
        r
    }
    /// `--debug`: verify the *reassembled* cache entry — parent layers spliced with this
    /// instruction's delta — which is what a later build restores, unlike [`Self::verify_snapshot`]
    /// (the frozen source overlay is always the full, consistent fs, so it can never expose an
    /// incomplete delta). Pull `key` back and e2fsck it. On corruption, `content_diff` the
    /// reassembly against the frozen source `snap` and report how many differing extents the
    /// drained `dirty` set failed to mark — pinpointing the capture gap that poisoned the layer.
    /// No-op unless `--debug`.
    fn verify_reassembly(
        &self,
        rg: &crate::config::Registry,
        key: &str,
        snap: &Path,
        dirty: &[(u64, u64)],
        total_size: u64,
        context: &str,
    ) -> Result<()> {
        if !self.debug {
            return Ok(());
        }
        let pulled = self.image_path(&format!("verify-{}", key.replace([':', '/'], "_")));
        let digest = crate::registry::try_pull_ext4(rg, CACHE_REPO, key, &pulled, context)
            .with_context(|| format!("--debug: pulling {context} back to verify the reassembly"))?;
        if digest.is_none() {
            bail!(
                "--debug: {context} vanished from the cache before its reassembly could be verified"
            );
        }
        let fsck = crate::ext4::fsck(&pulled);
        if let crate::ext4::FsckResult::Corrupt(report) = &fsck {
            // Localize the poisoning: the frozen `snap` is the full, correct fs, so every extent
            // where the reassembly differs is a cluster the delta got wrong; those disjoint from
            // `dirty` are exactly what the capture failed to record.
            let overlay = pulled.with_extension("cmp.qcow2");
            let localize = (|| -> Result<String> {
                crate::qcow2::create_overlay(&overlay, &pulled)?;
                // Full logical byte-compare over the whole image (holes included).
                let diffs = content_diff(snap, &overlay, &[(0, total_size)], &self.held_dirs())?;
                let missed: Vec<(u64, u64)> = diffs
                    .iter()
                    .copied()
                    .filter(|&(o, l)| !any_overlap(dirty, o, l))
                    .collect();
                Ok(format!(
                    "{} extent(s) differ from the frozen image; {} are outside the drained \
                     dirty set (missed by capture) — first: {:?}",
                    diffs.len(),
                    missed.len(),
                    missed.iter().take(8).collect::<Vec<_>>()
                ))
            })();
            let _ = std::fs::remove_file(&overlay);
            let _ = std::fs::remove_file(&pulled);
            let detail =
                localize.unwrap_or_else(|e| format!("(diff against source failed: {e:#})"));
            bail!(
                "--debug: reassembled {context} is a corrupt ext4 (e2fsck):\n{report}\n\
                 dirty-delta audit: {detail}\n\
                 the O(delta) capture produced an incomplete delta; rebuild with \
                 --cache-registry none to bypass it"
            );
        }
        let _ = std::fs::remove_file(&pulled);
        if let crate::ext4::FsckResult::Skipped(why) = fsck {
            eprintln!("virtkit: --debug: reassembly check of {context} skipped ({why})");
        }
        Ok(())
    }
    fn image_path(&self, stage: &str) -> PathBuf {
        self.scratch.join(format!("{}.ext4", label_slug(stage)))
    }
    /// Where a cache restore writes its `.vk_ro_img` manifest — a lazy view libkrun's
    /// virtio-blk reads chunk by chunk (`LazyChunkStorage`) instead of a reassembled ext4.
    fn lazy_image_path(&self, stage: &str) -> PathBuf {
        self.scratch
            .join(format!("{}.vk_ro_img", label_slug(stage)))
    }
    /// Restore `key` from the cache for `label`: a lazy view whose chunks the build leases
    /// ([`Self::lazy_image_path`]), or — where they could not be leased, so a gc of the store
    /// could take them from under the guest — the image reassembled in full at its
    /// [`Self::image_path`], with no view to check. The path, its digest, and whether it is a
    /// view; `None` when the cache does not have it.
    fn restore_cached(
        &self,
        rg: &crate::config::Registry,
        key: &str,
        label: &str,
        context: &str,
    ) -> Result<Option<(PathBuf, String, bool)>> {
        let lazy = self.lazy_image_path(label);
        let Some(view) = crate::registry::try_pull_ext4_lazy(
            rg,
            CACHE_REPO,
            key,
            &lazy,
            context,
            self.meter.as_deref(),
            Some(&self.lease),
        )?
        else {
            return Ok(None);
        };
        if view.protected {
            let mut dirs = self.chunk_dirs.lock().unwrap();
            dirs.insert(&lazy, view.dir);
            return Ok(Some((lazy, view.digest, true)));
        }
        let _ = std::fs::remove_file(&lazy);
        let ext4 = self.image_path(label);
        let digest = view.restore(CACHE_REPO, &ext4)?;
        Ok(digest.map(|d| (ext4, d, false)))
    }
    fn stage_image(&self, fs: &Rootfs) -> Result<PathBuf> {
        self.images
            .lock()
            .unwrap()
            .get(&fs.label)
            .cloned()
            .with_context(|| format!("no ext4 for stage {:?}", fs.label))
    }
    fn stage_overlay_path(&self, stage: &str) -> PathBuf {
        self.scratch.join(format!("{}.qcow2", label_slug(stage)))
    }
    /// Materialize `image` as an ext4 under `label`'s scratch path: restore the cached base
    /// (keyed by the image's manifest digest) or pull + flatten the OCI image and populate the
    /// cache. Returns the ext4, its base cache key, and the digest of the cached snapshot
    /// (`None` when nothing was cached) — the lineage a stage's first diff push chunks against.
    /// Shared by `from_image`, which wraps it as the stage's writable rootfs, and `pull`, which
    /// attaches it read-only as a `--from=<image>` source.
    fn materialize_image(&mut self, label: &str, image: &str) -> Result<(PathBuf, Option<String>)> {
        std::fs::create_dir_all(&self.scratch)
            .with_context(|| format!("creating {}", self.scratch.display()))?;
        let ext4 = self.image_path(label);
        // Base-image ext4 cache: the materialized base (OCI-flattened + free headroom) is keyed
        // by the image's manifest digest (resolved + memoized by resolve_base_digest, falling
        // back to the ref) and stored in the cache registry. A repeat build pulls it back
        // instead of re-running the pull/flatten/ext4-build — and, because the base's chunks
        // are now in the store, an instruction snapshot on a cold build dedups its unchanged
        // base region against them, so only the RUN's diff is compressed and uploaded.
        // Digest-keyed so a moved tag is not served a stale base (matching the chain-key seed).
        let digest = self.resolve_base_digest(image);
        let fetch = base_fetch_ref(image, digest.as_deref())?;
        let base_key = base_image_key(image, digest.as_deref());
        if let Some(rg) = self.cache.clone()
            && crate::registry::exists(&rg, CACHE_REPO, &base_key)
            && let Some((restored, digest, lazy)) =
                self.restore_cached(&rg, &base_key, label, image)?
        {
            if lazy {
                self.verify_lazy_view(&restored, &format!("cached image {image} (after load)"))?;
            }
            return Ok((restored, Some(digest)));
        }
        // pull + flatten the OCI image to a rootfs tar (no docker), then build the ext4.
        let tar = self.scratch.join(format!("{}.tar", label_slug(label)));
        // Swallow the pull's status lines: the live build dashboard owns the terminal
        // (a raw write would corrupt its cursor accounting) and already shows this
        // stage's FROM step, so the "pulling …"/"flattened …" notes are redundant here.
        block_on(crate::oci::pull_flatten(
            &fetch,
            &pull_creds(self.base_registry.as_ref(), image)?,
            &tar,
            &|_| {},
        ))
        .with_context(|| format!("pulling {image}"))?;
        // Build the base ext4 with free space for the RUN steps to write into (without it, only
        // a little slack is left, and a RUN of any size hits ENOSPC). The agent is NOT injected: it boots from the initramfs and pivots into this rootfs, so the
        // image stays clean (no agent binary baked in).
        crate::ext4::build_from_tar_injecting(
            &tar,
            &[],
            STAGE_FREE_BLOCKS,
            // No journal: the runtime boots a rw overlay over this ext4 (read-only), so
            // the journal is never used — during the build it is dead weight (a 4 MiB
            // circular log rewritten every RUN, so it never dedups and churns every
            // snapshot). Snapshots stay consistent via the fsfreeze quiesce.
            &crate::ext4::FsId {
                with_journal: false,
                ..Default::default()
            },
            &ext4,
        )?;
        let _ = std::fs::remove_file(&tar);
        // Populate the base cache (best-effort: a push failure must not fail the build).
        let mut digest = None;
        if let Some(rg) = self.cache.clone() {
            let boot_kind = crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk);
            match crate::registry::push_ext4(&rg, CACHE_REPO, &base_key, &ext4, boot_kind) {
                // pin the digest we just wrote, not the tag: another process may clobber
                // base_key with its own (byte-different) base before our first diff push.
                Ok(d) => digest = Some(d),
                Err(e) => {
                    eprintln!(
                        "virtkit: build base cache push of {image} failed ({e:#}) — not cached"
                    )
                }
            }
        }
        Ok((ext4, digest))
    }

    /// Register a freshly built or pulled raw ext4 `base` as `stage`'s image by wrapping it
    /// in a rw qcow2 overlay — the stage's guest boots that overlay directly and its writes
    /// accumulate into it (no separate boot overlay, no commit). The raw stays as the
    /// overlay's read-only backing; export later flattens the chain.
    fn wrap_base(&mut self, stage: &str, base: &Path) -> Result<()> {
        let overlay = self.stage_overlay_path(stage);
        crate::qcow2::create_overlay(&overlay, base)?;
        self.images
            .lock()
            .unwrap()
            .insert(stage.to_string(), overlay);
        Ok(())
    }
    /// Parent layers + total size for the next diff push: the previous push's layers held in
    /// memory, else (a stage's first instruction) fetched once from the registry by parent
    /// key. An empty parent ⇒ the diff push re-chunks the whole image (a full push that still
    /// reads the qcow2 natively and yields layers). Consumes `self.parent_layers`.
    fn parent_for_push(
        &mut self,
        rg: &crate::config::Registry,
        total_size: u64,
    ) -> (Vec<oci_client::manifest::OciDescriptor>, u64) {
        // A `FROM <stage>` fork's first push chains onto the parent's chunks: join the parent's
        // (possibly still-uploading) terminal push now, so its blobs are in the registry before
        // the fetch below references them, and seed the pinned digest it forked from. Runs
        // once — later pushes chain onto this stage's own in-memory `parent_layers`.
        if let Some(parent) = self.fork_parent.take() {
            self.join_pending(&parent);
            self.parent_digest = self.stage_last_digest.lock().unwrap().get(&parent).cloned();
        }
        match self.parent_layers.take() {
            Some((l, t)) => (l, t),
            // Resolve the parent ONLY by its pinned immutable digest — never by a mutable
            // cache-key tag. Under concurrent builds the tag may have been clobbered with a
            // byte-different snapshot of the same instruction, and reusing those chunks over
            // this stage's actual backing would corrupt the unchanged regions (see
            // `parent_digest`'s doc comment). No pinned digest (e.g. an earlier push failed, or
            // the fork's parent never recorded one) means no known-safe parent: fall through to
            // a full re-chunk rather than risk a tag lookup.
            None => match self.parent_digest.clone().and_then(|r| {
                crate::registry::fetch_chunks(rg, CACHE_REPO, &r)
                    .ok()
                    .flatten()
            }) {
                Some((l, t)) => (l, t),
                None => (Vec::new(), total_size),
            },
        }
    }

    /// Push `snap`'s `dirty` extents as this instruction's cache layer, clearing `holes` to zero
    /// and chaining the result onto the stage's parent layers. Record the result as the new
    /// parent. On failure, clear the pinned parent so the next push full-re-chunks instead of
    /// splicing stale bytes. This synchronous path handles metadata-only instructions that never
    /// booted a VM and `stage_end` re-pushes after the guest exits; live-guest paths push async.
    #[allow(clippy::too_many_arguments)]
    fn push_snapshot_sync(
        &mut self,
        rg: &crate::config::Registry,
        fs: &Rootfs,
        key: &str,
        boot_kind: &str,
        snap: &Path,
        dirty: &[(u64, u64)],
        holes: &[(u64, u64)],
        total_size: u64,
    ) -> Result<()> {
        let (parent_layers, parent_total) = self.parent_for_push(rg, total_size);
        match crate::registry::push_ext4_diff(
            rg,
            CACHE_REPO,
            key,
            snap,
            &self.held_dirs(),
            boot_kind,
            parent_total,
            dirty,
            holes,
            &parent_layers,
        ) {
            Ok((layers, total, digest)) => {
                self.parent_layers = Some((layers, total));
                self.record_stage_digest(&fs.label, &digest);
                self.parent_digest = Some(digest);
                // Verify what actually got cached (parent + this delta), not just the frozen
                // source — an incomplete delta reassembles to a corrupt ext4 that the source
                // check can never catch. `--debug` only.
                self.verify_reassembly(
                    rg,
                    key,
                    snap,
                    dirty,
                    total_size,
                    &format!("cached instruction {key}"),
                )?;
            }
            Err(e) => {
                eprintln!("virtkit: build cache push of {key} failed ({e:#}) — not cached");
                // This push published no digest. Clear the previous parent so the next diff
                // cannot splice stale bytes over this instruction's changes;
                // `parent_for_push` will re-chunk the full image. Also clear the stage map so
                // forks cannot reuse the superseded digest.
                self.parent_layers = None;
                self.parent_digest = None;
                self.forget_stage_digest(&fs.label);
            }
        }
        Ok(())
    }

    /// Re-push `key` from the finished image using only the guest shutdown's changes. `drained`
    /// contains the block device's dirty log since the last checkpoint, after all RUNs have
    /// finished and `cleanup` has quiesced the guest.
    ///
    /// Returns `false` when the log omits a newly allocated cluster, requiring the caller to
    /// republish everything the stage holds.
    fn repush_cleanup_delta(&mut self, fs: &Rootfs, key: &str, drained: DirtySet) -> Result<bool> {
        let Some(rg) = self.cache.clone() else {
            return Ok(false);
        };
        if self.uncacheable_keys.contains(key) {
            return Ok(false);
        }
        let img = self.stage_image(fs)?;
        let (data, zero, total_size) = {
            let mut q = crate::qcow2::Qcow2::open_held(&img, &self.held_dirs())?;
            let (data, zero) = q.own_extents()?;
            (data, zero, q.virtual_size())
        };
        let (written, discarded) = drained;
        // Apply the same guard as a mid-stage checkpoint: the log must cover every cluster
        // allocated since the pinned parent. `stage_prev_extents` records that parent's extents
        // when its checkpoint is published.
        let prev = self
            .stage_prev_extents
            .get(&fs.label)
            .cloned()
            .unwrap_or_default();
        let (dirty, holes) = match cleanup_delta(&data, &zero, &prev, &written, &discarded) {
            Ok(delta) => delta,
            Err(missed) => {
                let bytes: u64 = missed.iter().map(|&(_, l)| l).sum();
                eprintln!(
                    "virtkit: build: the guest's shutdown left {bytes} bytes the block \
                         device's dirty set does not report — re-pushing {key}'s whole image"
                );
                return Ok(false);
            }
        };
        let boot_kind =
            crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk).to_string();
        self.verify_snapshot(&img, &format!("snapshot of {key} (before upload)"))?;
        self.push_snapshot_sync(&rg, fs, key, &boot_kind, &img, &dirty, &holes, total_size)?;
        Ok(true)
    }

    /// Join the previous in-flight push (if any) and adopt its result as the parent for the
    /// next diff push: on success pin its layers + digest as the parent — on failure clear the
    /// pinned parent so the next diff has no known-safe parent and re-chunks fully, rather than
    /// splicing a stale digest's bytes over this stage's backing. Frees the pushed snapshot.
    /// Called before spawning the next push.
    fn harvest_prev_push(&mut self, label: &str) {
        let Some(inf) = self.inflight.take() else {
            return;
        };
        match join_push(inf.handle, inf.completed_stage) {
            Ok((layers, digest)) => {
                self.parent_layers = Some(layers);
                self.record_stage_digest(label, &digest);
                self.parent_digest = Some(digest);
            }
            Err(msg) => {
                eprintln!("virtkit: {msg} — not cached");
                self.parent_layers = None;
                self.parent_digest = None;
                self.forget_stage_digest(label);
            }
        }
        let _ = std::fs::remove_file(&inf.snap);
    }

    /// Resolve a stage's parked terminal push before a `FROM <stage>` fork pins its chunks.
    /// The permanent slot serializes siblings through take, join, and digest update. Success
    /// records the immutable digest before the first diff fetches chunks; failure leaves no
    /// parent, forcing a full push.
    fn join_pending(&self, label: &str) {
        let Some(slot) = self.pending.slot(label) else {
            return;
        };
        // Hold the slot across take, join, and digest update so a sibling cannot pin the
        // superseded parent. Recover poison because the contents survive a panic and cache
        // failures remain non-fatal.
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(inf) = slot.take() else {
            return;
        };
        match join_push(inf.handle, inf.completed_stage) {
            Ok((_, digest)) => self.record_stage_digest(label, &digest),
            Err(msg) => {
                eprintln!("virtkit: {msg} — not cached");
                self.forget_stage_digest(label);
            }
        }
        // Release the barrier before unlinking; snapshot cleanup cannot affect parent selection.
        drop(slot);
        let _ = std::fs::remove_file(&inf.snap);
    }

    /// Record `digest` as the cache parent for a `FROM <stage>` fork of `label`.
    /// Centralize writes because the map is shared across workers.
    fn record_stage_digest(&self, label: &str, digest: &str) {
        self.stage_last_digest
            .lock()
            .unwrap()
            .insert(label.to_string(), digest.to_string());
    }

    fn record_completed_stage(&self, label: &str, key: &str) {
        let Some(registry) = self
            .cache
            .as_ref()
            .filter(|_| !self.uncacheable_keys.contains(key))
        else {
            return;
        };
        let stage = CompletedStage {
            registry: registry.clone(),
            key: key.to_string(),
        };
        if let Some(slot) = self.pending.slot(label) {
            let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(inf) = slot.as_mut() {
                inf.completed_stage = Some(stage);
                return;
            }
        }
        let digest = self.stage_last_digest.lock().unwrap().get(label).cloned();
        if let Some(digest) = digest {
            stage.record(&digest);
        }
    }

    /// Remove `label`'s digest after a push fails to publish its changes. The previous digest
    /// is superseded; without a known registry parent, a `FROM <stage>` fork safely re-chunks
    /// the full image.
    fn forget_stage_digest(&self, label: &str) {
        self.stage_last_digest.lock().unwrap().remove(label);
    }
}

impl Drop for MicroVm {
    /// On an error mid-stage the backend can be dropped with a cache push still in flight:
    /// join it so its thread finishes and its snapshot raw is removed, rather than detaching
    /// the thread and leaking the multi-MB capture.
    fn drop(&mut self) {
        // Kill the guest first (a build-cancel teardown otherwise leaves it holding its RAM
        // while the push join below runs); the push reads an already-captured snapshot, not
        // the live VM, so this is independent of it. `VmSession`'s own `Drop` does the kill.
        self.session.take();
        if let Some(tmp) = self.tmp_disk.take() {
            let _ = std::fs::remove_file(tmp);
        }
        if let Some(scratch) = self.scratch_disk.take() {
            let _ = std::fs::remove_file(scratch);
        }
        if let Some(inf) = self.inflight.take() {
            if let Err(msg) = join_push(inf.handle, inf.completed_stage) {
                eprintln!("virtkit: {msg} — not cached");
            }
            let _ = std::fs::remove_file(&inf.snap);
        }
    }
}

/// Validate a RUN step's `--mount` specs and return the `from=scratch` mount's target, if any.
/// Enforces the from=scratch contract without touching the guest, so it is unit-testable: at
/// most one `from=scratch` per step (they would share the single scratch device), and `rw` /
/// `uid` / `gid` / `mode` only on a `from=scratch` mount — a stage or build-context bind is a
/// read-only view of committed bytes, always root-owned.
fn scratch_mount_target(specs: &[&Mount]) -> Result<Option<String>> {
    let mut scratch: Option<&Mount> = None;
    for m in specs {
        // tmpfs mounts are RAM-backed and mounted separately (mount_tmpfs): they take no
        // from=/source and are writable by nature, so they are exempt from the read-only
        // stage/context-bind restrictions below. Only size= is honored — reject uid/gid/mode
        // rather than silently ignore them (the guest mount never applies them).
        if m.typ == "tmpfs" {
            if m.uid.is_some() || m.gid.is_some() || m.mode.is_some() {
                bail!(
                    "RUN --mount=type=tmpfs at {:?}: only size= is supported (uid/gid/mode are not)",
                    m.target
                );
            }
            continue;
        }
        if m.from.as_deref() == Some("scratch") {
            if scratch.is_some() {
                bail!(
                    "RUN --mount: at most one type=bind,from=scratch mount per step is supported \
                     (they would share one scratch device); split the extra scratch across steps"
                );
            }
            scratch = Some(m);
            continue;
        }
        if m.rw {
            bail!(
                "RUN --mount ...,rw at {:?}: a writable mount is only supported with from=scratch \
                 (an ephemeral disk-backed scratch); a stage or build-context mount is always \
                 read-only",
                m.target
            );
        }
        if m.uid.is_some() || m.gid.is_some() || m.mode.is_some() {
            bail!(
                "RUN --mount ...,uid/gid/mode at {:?}: only supported with from=scratch",
                m.target
            );
        }
    }
    match scratch {
        Some(m) => {
            Ok(Some(m.target.clone().context(
                "RUN --mount=type=bind,from=scratch requires target=",
            )?))
        }
        None => Ok(None),
    }
}

/// Resolve a `COPY` destination against the active `WORKDIR`: an absolute dest is used
/// verbatim, a relative one joins onto `workdir` (Docker semantics), which is absolute.
pub fn resolve_copy_dest(dest: &str, workdir: &str) -> String {
    if dest.starts_with('/') {
        return dest.to_string();
    }
    // "/" -> "" so joining never doubles the slash; any other workdir loses its trailing /.
    let wd = workdir.trim_end_matches('/');
    let rel = dest.strip_prefix("./").unwrap_or(dest);
    if rel.is_empty() || rel == "." {
        format!("{wd}/") // WORKDIR itself, as a directory target
    } else {
        format!("{wd}/{rel}")
    }
}

impl Executor for MicroVm {
    fn set_stage_guest(&mut self, hint: &super::parser::GuestHint) {
        self.mem = hint.mem.clone().unwrap_or_else(|| self.build_mem.clone());
        // A shared budget settles at admission; until then, size as if alone.
        self.cpus = hint.cpus.unwrap_or_else(|| self.build_cpus.for_active(1));
        self.cpus_pinned = hint.cpus.is_some();
        self.declared = self.net.declared(hint.egress.as_ref());
    }
    fn stage_admitted(&mut self, active: usize) {
        if !self.cpus_pinned {
            self.cpus = self.build_cpus.for_active(active);
        }
    }
    fn stage_mem_mib(&self) -> Option<u64> {
        Some(self.mem_mib())
    }
    fn from_image(&mut self, stage: &str, image: &str) -> Result<Rootfs> {
        // The stage's writable working rootfs: a qcow2 overlay over the materialized base,
        // whose cache key + digest seed this stage's snapshot lineage.
        let (ext4, digest) = self.materialize_image(stage, image)?;
        self.wrap_base(stage, &ext4)?;
        // A cached base is already published. Record it so a stage with no instructions can
        // still provide a pinned parent to a `FROM <stage>` fork instead of forcing a full
        // re-chunk.
        if let Some(d) = &digest {
            self.record_stage_digest(stage, d);
        }
        self.parent_digest = digest;
        self.parent_layers = None;
        Ok(Rootfs {
            label: stage.to_string(),
        })
    }
    fn from_scratch(&mut self, stage: &str) -> Result<Rootfs> {
        // `FROM scratch` is an empty base. COPY (from a stage or the context) still needs
        // a guest to drive the copy; the guest's agent boots from the initramfs and pivots
        // into this rootfs, so an empty ext4 is enough — no agent is baked in, leaving the
        // assembled image byte-clean.
        std::fs::create_dir_all(&self.scratch)
            .with_context(|| format!("creating {}", self.scratch.display()))?;
        let ext4 = self.image_path(stage);
        let empty_tar = self
            .scratch
            .join(format!("{}-empty.tar", label_slug(stage)));
        // A valid empty tar archive is the two 512-byte end-of-archive zero records.
        std::fs::write(&empty_tar, [0u8; 1024])
            .with_context(|| format!("writing {}", empty_tar.display()))?;
        crate::ext4::build_from_tar_injecting(
            &empty_tar,
            &[],
            STAGE_FREE_BLOCKS,
            &crate::ext4::FsId {
                with_journal: false,
                ..Default::default()
            },
            &ext4,
        )?;
        let _ = std::fs::remove_file(&empty_tar);
        self.wrap_base(stage, &ext4)?;
        // No cached parent snapshot (the base is empty, built locally); the first COPY
        // here falls back to a full push if caching is enabled.
        self.parent_digest = None;
        self.parent_layers = None;
        Ok(Rootfs {
            label: stage.to_string(),
        })
    }
    fn from_stage(&mut self, stage: &str, parent: &Rootfs) -> Result<Rootfs> {
        // COW fork: a qcow2 overlay backed by the parent stage's image (itself a qcow2), so
        // this stage mutates only its own diff while the parent stays immutable (it may also
        // be the base of sibling stages or a COPY --from source). No data copy — instant, and
        // the overlay holds just this stage's writes.
        let src = self.stage_image(parent)?;
        let overlay = self.stage_overlay_path(stage);
        crate::qcow2::create_overlay(&overlay, &src)
            .with_context(|| format!("forking {} -> {}", src.display(), overlay.display()))?;
        self.images
            .lock()
            .unwrap()
            .insert(stage.to_string(), overlay);
        // The fork boots from the parent's local image above; only its *first cache push* needs
        // the parent's chunks in the registry (to diff against instead of re-chunking the whole
        // image). The parent's terminal push may still be uploading, so defer joining it — record
        // the parent label and let the first `parent_for_push` join it, overlapping that upload
        // with this fork's first RUN rather than stalling the fork's start.
        self.fork_parent = Some(parent.label.clone());
        self.parent_digest = None;
        self.parent_layers = None;
        Ok(Rootfs {
            label: stage.to_string(),
        })
    }
    fn pull(&mut self, image: &str) -> Result<Rootfs> {
        // A `--from=<image>` source: the image's materialized ext4, attached read-only like a
        // source stage's (the attach path detects the raw format), memoized so several
        // instructions referencing the same image pull and flatten it once. The stage's own cache
        // lineage (`parent_digest`) is deliberately untouched: this is a source, not a
        // base. It is materialized exactly like a base, free headroom and all — nothing here
        // will write to it, but building it any other way would fork the base cache entry the
        // same image shares with a `FROM` that uses it.
        let label = image_source_label(image);
        // Serialize on this image before consulting the memo: two stages reading the same one
        // run concurrently, and the loser of a race would rewrite the ext4 the winner already
        // has attached. Waiting here costs nothing the second stage was not going to spend.
        let lock = {
            let mut locks = self.image_locks.lock().unwrap();
            Arc::clone(locks.entry(label.clone()).or_default())
        };
        let _materializing = lock.lock().unwrap();
        if self.images.lock().unwrap().contains_key(&label) {
            return Ok(Rootfs { label });
        }
        let (ext4, _) = self.materialize_image(&label, image)?;
        self.images.lock().unwrap().insert(label.clone(), ext4);
        Ok(Rootfs { label })
    }
    fn context_source(&mut self, name: &str, dir: &Path) -> Result<Rootfs> {
        // Served like a source stage: the directory is packed into an ext4 and attached
        // read-only. (The stage's own build context rides a virtiofs share, but a guest gets
        // just the one, so every *extra* context becomes a disk.) Packed once per build.
        let label = context_source_label(name);
        // Serialized per context, for the reason `pull` is: two stages reading the same one run
        // concurrently, and the loser of a race would repack the ext4 the winner has attached.
        let lock = {
            let mut locks = self.image_locks.lock().unwrap();
            Arc::clone(locks.entry(label.clone()).or_default())
        };
        let _packing = lock.lock().unwrap();
        if self.images.lock().unwrap().contains_key(&label) {
            return Ok(Rootfs { label });
        }
        std::fs::create_dir_all(&self.scratch)
            .with_context(|| format!("creating {}", self.scratch.display()))?;
        let ext4 = self.image_path(&label);
        // Hide the owners and the mode bits that the stage's own context hides (see
        // `run::context_share`). A context staged by `ADD` already has its final modes:
        // `add::store` hid these bits on plain files, and unpacked files keep the modes of their
        // archive.
        let hidden_mode = if super::add::is_staged(name) {
            0
        } else {
            crate::run::CONTEXT_HIDDEN_MODE as u16
        };
        crate::ext4::build_from_dir_root_owned(dir, hidden_mode, &ext4)
            .with_context(|| format!("packing build context {name} ({})", dir.display()))?;
        self.images.lock().unwrap().insert(label.clone(), ext4);
        Ok(Rootfs { label })
    }
    fn run(
        &mut self,
        fs: &Rootfs,
        cmd: &Cmdline,
        heredoc: Option<&str>,
        mounts: &[ResolvedMount<'_>],
        state: &ShellState,
    ) -> Result<()> {
        let mut needed: Vec<&str> = Vec::new();
        for m in mounts {
            if let Some(src) = m.from
                && !needed.contains(&src.label.as_str())
            {
                needed.push(src.label.as_str());
            }
        }
        // `from=scratch` asks for an empty, writable, disk-backed scratch fs at the target
        // (BuildKit's writable-bind idiom, disk-backed so it dodges the ½·RAM tmpfs cap). It
        // is served by an ephemeral scratch disk attached to the guest — provisioned on demand
        // and mounted directly at the target. One per step (a second would need to share the
        // single device); split extra scratch needs across steps.
        let specs: Vec<&Mount> = mounts.iter().map(|m| m.spec).collect();
        let scratch_target = scratch_mount_target(&specs)?;
        let scratch = specs
            .iter()
            .copied()
            .find(|m| m.from.as_deref() == Some("scratch"));
        let needs_scratch = scratch_target.is_some();
        // Boot the stage's guest once (on the first step that needs it) and reuse it while its
        // attached source batch satisfies the next instruction.
        self.ensure_session_with(fs, &needed, needs_scratch)?;

        // Resolve `--mount=type=bind,from=<stage>`: each binds the source stage's
        // `source` subtree at `target` (read-only) for the command's duration.
        // For each mount: an optional (device, scratch mountpoint) to mount first (a
        // cross-stage source), the absolute source to bind from, and the bind target.
        // A `from=<stage>` mount attaches that stage's ext4 read-only; a `from`-less
        // `type=bind` mount binds a subtree of the build context (already virtiofs-mounted
        // at CONTEXT_MOUNT) — the standard `--mount=type=bind,source=/setup.sh,...` idiom.
        // (optional source (device, mountpoint), bind source path, bind target).
        type Bind = (Option<(String, String)>, String, String);
        let mut binds: Vec<Bind> = Vec::new();
        // `type=tmpfs` mounts: an empty RAM-backed fs at the target for the RUN's duration
        // (never committed to the layer). (target, size). Mounted after the binds, torn down
        // with them.
        let mut tmpfs: Vec<(String, Option<String>)> = Vec::new();
        for (i, m) in mounts.iter().enumerate() {
            // Scratch mounts are wired separately (mounted rw at the target, not bind-mounted).
            if m.spec.from.as_deref() == Some("scratch") {
                continue;
            }
            let source = m.spec.source.clone().unwrap_or_else(|| "/".into());
            let target = m
                .spec
                .target
                .clone()
                .context("RUN --mount=bind requires target=")?;
            if m.spec.typ == "tmpfs" {
                // tmpfs takes no from=/source; size= is its only honored option.
                tmpfs.push((target, m.spec.size.clone()));
                continue;
            }
            match m.from {
                Some(src_fs) => {
                    let dev = self.source_dev.get(&src_fs.label).with_context(|| {
                        format!("RUN --mount from={}: source not attached", src_fs.label)
                    })?;
                    let mp = format!("/mnt/m-{}-{i}", label_slug(&src_fs.label));
                    let bindsrc = format!("{mp}/{}", source.trim_start_matches('/'));
                    binds.push((Some((dev.clone(), mp)), bindsrc, target));
                }
                None if m.spec.typ == "bind" => {
                    let bindsrc = format!(
                        "{}/{}",
                        crate::run::CONTEXT_MOUNT,
                        source.trim_start_matches('/')
                    );
                    binds.push((None, bindsrc, target));
                }
                None => bail!(
                    "microVM RUN --mount type={} without from=<stage> is not supported",
                    m.spec.typ
                ),
            }
        }
        // Preserve exec-form argument boundaries in errors.
        let shown = render_cmd(cmd);
        crate::run::check_guest_env(&state.env)
            .context("RUN: an ENV cannot be passed to the step")?;
        crate::run::check_guest_env(&state.build_args)
            .context("RUN: an ARG cannot be passed to the step")?;
        let (argv, env, dir) = run_command(cmd, heredoc.is_some(), state);
        let user = match state.user.as_str() {
            "" | "root" => None,
            u => Some(u.to_string()),
        };
        let sink = self.output_sink.clone();
        let session = self.session.as_ref().expect("session booted");
        // vk's /etc/hosts and /etc/resolv.conf, for this step only. Before the mounts, which
        // can target them.
        let step_etc = |op: &str| {
            let argv = [GUEST_AGENT.to_string(), "step-etc".into(), op.into()];
            block_on(session.exec(&argv, None, &sink))
        };
        if step_etc("enter")? != 0 {
            bail!("RUN: setting up its /etc/hosts and /etc/resolv.conf failed");
        }
        // Mount the ephemeral writable scratch at its target (rw). Defaults to the ext4
        // root:root 0755 (like BuildKit); optional uid/gid/mode override it so a non-root RUN
        // can write. The agent validates and applies them (`-` = keep the default).
        if let Some(target) = &scratch_target {
            let dev = session
                .scratch_dev()
                .context("internal: from=scratch mount but no scratch disk attached")?;
            let spec = scratch.expect("scratch_target implies a scratch mount");
            let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".into());
            let ms = [
                GUEST_AGENT.to_string(),
                "mount".into(),
                "--scratch".into(),
                dev.to_string(),
                target.clone(),
                opt(&spec.uid),
                opt(&spec.gid),
                opt(&spec.mode),
            ];
            if block_on(session.exec(&ms, None, &sink))? != 0 {
                bail!("RUN --mount from=scratch: mounting the scratch device at {target} failed");
            }
        }
        // Set up the bind mounts: mount each source device read-only, then bind its
        // subtree at the target.
        for (device, bindsrc, target) in &binds {
            if let Some((dev, mp)) = device {
                let m1 = [
                    GUEST_AGENT.to_string(),
                    "mount".into(),
                    "--ro".into(),
                    dev.clone(),
                    mp.clone(),
                ];
                if block_on(session.exec(&m1, None, &sink))? != 0 {
                    bail!("RUN --mount: mounting source device {dev} failed");
                }
            }
            let m2 = [
                GUEST_AGENT.to_string(),
                "mount".into(),
                "--bind".into(),
                bindsrc.clone(),
                target.clone(),
            ];
            if block_on(session.exec(&m2, None, &sink))? != 0 {
                bail!("RUN --mount: bind-mounting {bindsrc} at {target} failed");
            }
        }
        // Mount each tmpfs at its target: an empty RAM-backed fs for the RUN's duration,
        // torn down afterwards so nothing lands in the committed layer. `size=` caps it
        // (`-` = the kernel default, ½ RAM); the default 1777 mode lets a non-root RUN write.
        for (target, size) in &tmpfs {
            let ms = [
                GUEST_AGENT.to_string(),
                "mount".into(),
                "--tmpfs".into(),
                target.clone(),
                size.clone().unwrap_or_else(|| "-".into()),
            ];
            if block_on(session.exec(&ms, None, &sink))? != 0 {
                bail!("RUN --mount=type=tmpfs: mounting tmpfs at {target} failed");
            }
        }
        let kills_before = block_on(session.oom_count());
        // Like the shell script, create WORKDIR after mounting. A mount may
        // hide the image's directory.
        let unmade = match dir.as_deref().filter(|dir| *dir != "/") {
            Some(dir) => {
                let mkdir = mkdir_argv(dir, super::workdir_owner(&state.user));
                (block_on(session.exec(&mkdir, None, &sink))? != 0).then_some(dir)
            }
            None => None,
        };
        // Start failures still need mount teardown. Other exec errors abandon
        // the guest with its mounts.
        let ran = if let Some(dir) = unmade {
            Err(format!("creating its working directory {dir} failed"))
        } else {
            match block_on(session.exec_env(&argv, env, dir, user, &sink)) {
                Ok(code) => Ok(code),
                Err(e) if crate::guestexec::is_start_failure(&e) => Err(e.root_cause().to_string()),
                Err(e) => return Err(e),
            }
        };
        let unmounts = teardown_order(
            scratch_target.as_ref(),
            binds
                .iter()
                .map(|(device, _, target)| (device.as_ref().map(|(_, mp)| mp), target)),
            tmpfs.iter().map(|(target, _)| target),
        );
        let teardown = unmount_all(session, unmounts.into_iter(), &sink)
            .context("RUN: tearing its mounts down");
        let failure = match ran {
            Ok(0) => {
                teardown?;
                // Only after a step that worked: a failed one's image is dropped.
                if step_etc("leave")? != 0 {
                    bail!(
                        "RUN: taking vk's /etc/hosts and /etc/resolv.conf out of the image failed"
                    );
                }
                return Ok(());
            }
            Ok(code) => run_failure(code, &shown, heredoc),
            Err(why) => format!("RUN {}: {why}", heredoc.unwrap_or(&shown)),
        };
        let oom_after = || block_on(session.oom_count());
        Err(step_failure(kills_before, oom_after, failure, teardown))
    }
    fn copy(&mut self, fs: &Rootfs, op: &Copy, from: Option<&Rootfs>, workdir: &str) -> Result<()> {
        let needed: Vec<&str> = from.map(|src| vec![src.label.as_str()]).unwrap_or_default();
        self.ensure_session_with(fs, &needed, false)?;
        // The source tree lives at `root` in the guest: a `--from` stage is mounted
        // read-only from its attached device; the build context is already mounted (over
        // virtiofs) at CONTEXT_MOUNT by the agent at boot.
        let (root, mount): (String, Option<String>) = match from {
            Some(src) => {
                let dev = self
                    .source_dev
                    .get(&src.label)
                    .with_context(|| {
                        format!(
                            "COPY --from={}: source not attached to this stage",
                            src.label
                        )
                    })?
                    .clone();
                let mp = format!("/mnt/src-{}", label_slug(&src.label));
                let session = self.session.as_ref().expect("session booted");
                let m = [
                    GUEST_AGENT.to_string(),
                    "mount".into(),
                    "--ro".into(),
                    dev,
                    mp.clone(),
                ];
                if block_on(session.exec(&m, None, &self.output_sink))? != 0 {
                    bail!("mounting source {} for COPY failed", src.label);
                }
                (mp.clone(), Some(mp))
            }
            None => (crate::run::CONTEXT_MOUNT.to_string(), None),
        };
        let session = self.session.as_ref().expect("session booted");
        // agent copy --root R [--chown u:g] [--chmod OCTAL] [--ignore-root R] -- <src>... <dst>:
        // the agent cleans each source beneath R, and only the source is a pattern.
        let mut argv = vec![
            GUEST_AGENT.to_string(),
            "copy".to_string(),
            "--root".to_string(),
            root.clone(),
        ];
        // context COPY: apply the context's .dockerignore — for the stage's own context and
        // for a named build context alike (its directory is packed with its .dockerignore, and
        // the cache key already hashes only the files it does *not* ignore, so the copy must
        // match). A stage or image source is a committed rootfs, not a context: nothing is
        // ignored there.
        if from.is_none_or(is_context_source) {
            argv.push("--ignore-root".into());
            argv.push(root.clone());
        }
        if let Some(c) = &op.chown {
            argv.push("--chown".into());
            argv.push(c.clone());
        }
        if let Some(c) = &op.chmod {
            argv.push("--chmod".into());
            argv.push(c.clone());
        }
        argv.push("--".into());
        argv.extend(op.sources.iter().cloned());
        argv.push(resolve_copy_dest(&op.dest, workdir));
        let kills_before = block_on(session.oom_count());
        let code = block_on(session.exec(&argv, None, &self.output_sink))?;
        let teardown = unmount_all(session, mount.iter(), &self.output_sink)
            .context("COPY: unmounting its source");
        if code != 0 {
            let src = from.map_or("context", |f| f.label.as_str());
            let sources: Vec<_> = op
                .sources
                .iter()
                .map(|s| super::add::shown_source(s))
                .collect();
            let failure = format!("COPY from {src} {sources:?} -> {} failed", op.dest);
            let oom_after = || block_on(session.oom_count());
            return Err(step_failure(kills_before, oom_after, failure, teardown));
        }
        teardown
    }
    fn workdir(&mut self, fs: &Rootfs, dir: &str, owner: Option<&str>) -> Result<()> {
        self.ensure_session_with(fs, &[], false)?;
        let session = self.session.as_ref().expect("session booted");
        let argv = mkdir_argv(dir, owner);
        if block_on(session.exec(&argv, None, &self.output_sink))? != 0 {
            bail!("WORKDIR {dir}: creating the directory failed");
        }
        Ok(())
    }
    fn export_ext4(&mut self, fs: &Rootfs, out: &Path, format: ImageFormat) -> Result<Exported> {
        let image = self.stage_image(fs)?;
        let dirs = self.held_dirs();
        let mut q = crate::qcow2::Qcow2::open_held(&image, &dirs)?;
        let what = out.display().to_string();
        let mut exported = match format {
            ImageFormat::Raw => {
                // A fully cached stage is an untouched overlay over restored raw ext4. Rename
                // its same-filesystem backing instead of flattening a full copy.
                let moved = q
                    .empty_raw_backing()?
                    .filter(|raw| std::fs::rename(raw, out).is_ok())
                    .is_some();
                if !moved {
                    if let Some(view) = q.empty_lazy_backing()? {
                        // For the lazy form (libkrun's default), reassemble the cached chunks
                        // on every core instead of decoding through the overlay reader.
                        crate::qcow2::materialize_lazy_parallel(&view, out, &dirs).with_context(
                            || format!("exporting {} -> {}", view.display(), out.display()),
                        )?;
                    } else {
                        // Otherwise flatten the qcow2 overlay chain natively into a raw ext4
                        // (a base ext4 plus the stage's CoW layers; sparse, like qemu-img
                        // convert).
                        crate::qcow2::flatten_to_raw(&image, out, &dirs).with_context(|| {
                            format!("exporting {} -> {}", image.display(), out.display())
                        })?;
                    }
                }
                Exported::raw(out)?
            }
            ImageFormat::Qcow2 => {
                // Write either source into fresh qcow2 clusters: decode cached chunks on
                // every core, or read through the overlay chain.
                let mut w = crate::qcow2::Qcow2Writer::create(out, q.virtual_size(), 0o666)?;
                if let Some(view) = q.empty_lazy_backing()? {
                    crate::qcow2::materialize_lazy_into(&view, &mut w, &dirs).with_context(
                        || format!("exporting {} -> {}", view.display(), out.display()),
                    )?;
                } else {
                    crate::qcow2::flatten_into(&image, &mut w, &dirs).with_context(|| {
                        format!("exporting {} -> {}", image.display(), out.display())
                    })?;
                }
                Exported::Qcow2(w)
            }
        };
        drop(q);
        self.images.lock().unwrap().remove(&fs.label);
        // Zero the superblock's volatile bookkeeping (write/mount/check times + the
        // kbytes-written/mount counters), so a fully-cached restore exports the same bytes as
        // the cold build that filled the cache. That is the whole guarantee: an uncached rebuild
        // of this stage does not reproduce the bytes (see `normalize_superblock`).
        if let Some(io) = exported.io() {
            crate::ext4::normalize_superblock_in(io, &what)?;
        }
        // Left journal-less here deliberately (a journal is dead weight under the
        // rw-overlay build runtime and churns every snapshot): the caller stamps the
        // content-freshness UUID next, and `ext4::set_uuid_in` refuses an already-journaled
        // image (the JBD2 superblock embeds the UUID at journal creation), so `journal:
        // true` in `Options` is applied by the caller, via `ext4::add_journal_in`, only after
        // that stamp — never here.
        Ok(exported)
    }

    fn cache_has(&mut self, key: &str) -> bool {
        // Keys marked non-cacheable (a `vk build --disk` stage, whose disk output is an
        // external side effect the cache does not capture) never hit — restoring would
        // skip the disk-writing RUNs.
        if self.uncacheable_keys.contains(key) {
            return false;
        }
        match &self.cache {
            Some(rg) => crate::registry::exists(rg, CACHE_REPO, key),
            None => false,
        }
    }
    fn cache_has_many(&mut self, keys: &[&str]) -> Vec<bool> {
        let Some(rg) = &self.cache else {
            return vec![false; keys.len()];
        };
        // Non-cacheable keys never hit (see `cache_has`); the rest go to the registry in
        // one round-trip, and the answers are put back in the callers' order.
        let asked: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|k| !self.uncacheable_keys.contains(*k))
            .collect();
        let mut found = crate::registry::exists_many(rg, CACHE_REPO, &asked).into_iter();
        keys.iter()
            .map(|k| !self.uncacheable_keys.contains(*k) && found.next().unwrap_or(false))
            .collect()
    }
    fn build_lock(
        &mut self,
        key: &str,
        on_wait: &mut dyn FnMut(&str),
    ) -> Option<crate::registry::BuildLock> {
        let rg = self.cache.as_ref()?;
        crate::registry::build_lock(
            rg,
            &crate::registry::lock_name(rg, CACHE_REPO, key),
            on_wait,
        )
    }
    fn check_build_failure(&mut self, key: &str) -> Option<vk_registry::FailInfo> {
        let rg = self.cache.as_ref()?;
        crate::registry::check_build_failure(rg, &crate::registry::lock_name(rg, CACHE_REPO, key))
    }
    fn report_build_failure(&mut self, key: &str, reason: &str) {
        if let Some(rg) = self.cache.as_ref() {
            let name = crate::registry::lock_name(rg, CACHE_REPO, key);
            crate::registry::report_build_failure(rg, &name, reason);
        }
    }
    fn cache_restore(&mut self, fs: &Rootfs, key: &str) -> Result<()> {
        let Some(rg) = self.cache.clone() else {
            bail!("cache_restore with no cache registry");
        };
        // pull a `.vk_ro_img` view over the snapshot's ext4 (chunk-cached, byte-exact), then
        // wrap it in a rw qcow2 so any remaining instructions can boot it directly and write
        // into the overlay.
        let Some((restored, digest, lazy)) = self.restore_cached(&rg, key, &fs.label, &fs.label)?
        else {
            bail!("cached instruction {key} vanished from the registry");
        };
        if lazy {
            self.verify_lazy_view(&restored, &format!("cached instruction {key} (after load)"))?;
        }
        self.wrap_base(&fs.label, &restored)?;
        // Record the restored digest under the stage label; `parent_for_push` only checks this
        // map. Restores are byte-exact and forks write to their own overlays, so these chunks
        // exactly back the child's first diff.
        self.record_stage_digest(&fs.label, &digest);
        // the restored snapshot is the parent the next save diffs against — pin its digest.
        self.parent_digest = Some(digest);
        Ok(())
    }
    fn restored_mid_stage(&mut self, fs: &Rootfs) -> bool {
        // What the agent's `cleanup` removes last (its `EPHEMERAL_REGISTRY`).
        let found = self.stage_image(fs).and_then(|image| {
            let disk = vk_disk::diskimg::DiskImage::open_held(&image, &self.held_dirs())?;
            crate::ext4_read::Ext4Reader::open_image(disk, &image.display().to_string())?
                .lookup("/.virtkit-ephemeral")
        });
        match found {
            Ok(ino) => ino.is_some(),
            Err(e) => {
                eprintln!(
                    "virtkit: build: could not check whether the cached stage {} is complete \
                     ({e:#})",
                    fs.label
                );
                false
            }
        }
    }
    fn finish_restored(&mut self, fs: &Rootfs, key: &str) -> Result<()> {
        // `stage_end` replaces only a snapshot known to be this stage's last.
        self.last_saved_key
            .insert(fs.label.clone(), key.to_string());
        self.ensure_session_with(fs, &[], false)
    }
    fn cache_save(&mut self, fs: &Rootfs, key: &str) -> Result<()> {
        // Don't cache a `--disk` key: restoring it would skip disk-writing RUNs. The stage map
        // may retain an older digest, which is safe because `--disk` only marks target-stage
        // keys and the target is last in build order, so nothing forks it.
        if self.uncacheable_keys.contains(key) {
            return Ok(());
        }
        let Some(rg) = self.cache.clone() else {
            return Ok(());
        };
        self.last_saved_key
            .insert(fs.label.clone(), key.to_string());
        let boot_kind =
            crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk).to_string();

        // No live guest: either a metadata-only instruction that never booted one (rare), or a
        // `stage_end` re-push after it exited (routine). The static stage image is stable, so push
        // it synchronously without a freeze or copy. Its full data set is the delta, deduplicated
        // against the parent chain. Send explicit-zero clusters as holes: after `fstrim` they span
        // the filesystem's free space, and reading them would re-chunk the whole disk only for the
        // store to drop the resulting zero chunks.
        if self.session.is_none() {
            let img = self.stage_image(fs)?;
            self.verify_snapshot(&img, &format!("snapshot of {key} (before upload)"))?;
            let (data, holes, total_size) = {
                let mut q = crate::qcow2::Qcow2::open_held(&img, &self.held_dirs())?;
                let (data, zero) = q.own_extents()?;
                (data, zero, q.virtual_size())
            };
            return self
                .push_snapshot_sync(&rg, fs, key, &boot_kind, &img, &data, &holes, total_size);
        }

        // Live guest with block-level dirty tracking: freeze the fs, drain the clusters the block
        // device recorded this interval (folding in any carried across mid-stage reboots), and
        // check newly allocated clusters against the dirty set. Abort on a gap to avoid
        // caching stale data. Push the interval's changes in the background.
        //
        // Join the previous push before trim so the stage normally keeps only one snapshot.
        // Resolve the parent now to determine which ranges to copy. Waiting for either push
        // (this stage or its `FROM <stage>` parent) or the registry would prolong the freeze.
        self.harvest_prev_push(&fs.label);
        let total_size = crate::qcow2::virtual_size(self.session.as_ref().unwrap().image())?;
        let (parent_layers, parent_total) = self.parent_for_push(&rg, total_size);

        // Discard blocks freed since the last checkpoint *before* quiescing (a frozen fs
        // rejects the discard), so the allocation map below lists only live data — a file
        // created and deleted within this interval never enters the delta.
        block_on(self.session.as_ref().unwrap().trim());
        let frozen = block_on(self.session.as_ref().unwrap().freeze());
        // Drain, check for gaps and take the snapshot while frozen. Thaw even on error.
        let prepared = (|| -> Result<CapturedDelta> {
            let (image, written, discarded, cumulative) = {
                let session = self.session.as_ref().unwrap();
                let (written, discarded) = session.drain_dirty()?;
                let image = session.image().to_path_buf();
                let mut q = crate::qcow2::Qcow2::open_held(&image, &self.held_dirs())?;
                // The overlay's allocated clusters — ground truth for what the guest wrote,
                // since a write cannot reach the disk without allocating its cluster.
                let cumulative = q.data_extents()?;
                (image, written, discarded, cumulative)
            };
            // Fold in anything drained across mid-stage reboots since the last checkpoint
            // (last-operation-wins), then reset the carry — so the set is per-checkpoint, not
            // per-VM-boot. `written` is read and pushed as data; `discarded` becomes holes.
            let carried = self.dirty_carry.remove(&fs.label).unwrap_or_default();
            let (written, discarded) = merge_dirty(carried, (written, discarded));
            // Every cluster newly allocated this interval (`cumulative - prev`) must be
            // written or discarded: a mutation cannot reach the disk without allocating its
            // cluster. An absent cluster is a write the side-channel dropped; abort before
            // caching a stale delta.
            let touched = coalesce_ranges([written.clone(), discarded.clone()].concat());
            let prev = self
                .stage_prev_extents
                .get(&fs.label)
                .cloned()
                .unwrap_or_default();
            let missed = subtract_ranges(&subtract_ranges(&cumulative, &prev), &touched);
            if !missed.is_empty() {
                let bytes: u64 = missed.iter().map(|&(_, l)| l).sum();
                bail!(
                    "dirty-tracking gap at {key}: {} newly-allocated extent(s) ({bytes} bytes) \
                     were written but absent from the block device's dirty set. First: {:?}",
                    missed.len(),
                    missed.iter().take(6).collect::<Vec<_>>()
                );
            }
            // Data to read and push: written clusters the snapshot still holds. Clamping to
            // the allocation map drops a written-then-freed cluster (deallocated, so a read
            // would fail) and keeps the delta to what actually changed. A discarded cluster is
            // never read — it is pushed as a hole below, so the reassembly clears the parent's
            // stale bytes there instead of reusing them.
            let delta = intersect_ranges(&written, &cumulative);
            let holes = subtract_ranges(&discarded, &delta);
            self.stage_prev_extents.insert(fs.label.clone(), cumulative);
            // Keep the push's view stable after thaw. Try a reflink first, then a sparse
            // copy covering regenerated parent chunks and new writes. Copy the full overlay
            // if `snapshot_reads` returns `None` or the layout rules out a sparse copy.
            let reads = snapshot_reads(self.debug, &parent_layers, &delta, &holes);
            self.push_seq += 1;
            let snap = self.image_path(&format!("{}.{}.cap.qcow2", fs.label, self.push_seq));
            let copy = crate::qcow2::snapshot(&image, &snap, reads.as_deref())?;
            let readable = reads.filter(|_| copy == crate::qcow2::SnapshotCopy::Sparse);
            self.verify_snapshot(&snap, &format!("snapshot of {key} (before upload)"))?;
            Ok((snap, delta, holes, readable))
        })();
        block_on(self.session.as_ref().unwrap().thaw(frozen));
        let (snap, delta, holes, readable) = prepared?;

        // This push can overlap the next RUN. Joining each push before starting the next
        // keeps the stage's parent layers in order. Stages can push concurrently because
        // the content-addressed store publishes temporary files by atomic rename.
        // A `FROM <stage>` fork calls `join_pending` before fetching the parent's chunks.
        let snap_push = snap.clone();
        let dirs = self.held_dirs();
        let key_s = key.to_string();
        let timings = Arc::clone(&self.timings);
        let handle = std::thread::spawn(move || -> PushOutput {
            let t = std::time::Instant::now();
            let (layers, total, digest) = match &readable {
                Some(readable) => crate::registry::push_ext4_diff_partial(
                    &rg,
                    CACHE_REPO,
                    &key_s,
                    &snap_push,
                    &dirs,
                    &boot_kind,
                    parent_total,
                    &delta,
                    &holes,
                    &parent_layers,
                    readable,
                )?,
                None => crate::registry::push_ext4_diff(
                    &rg,
                    CACHE_REPO,
                    &key_s,
                    &snap_push,
                    &dirs,
                    &boot_kind,
                    parent_total,
                    &delta,
                    &holes,
                    &parent_layers,
                )?,
            };
            timings.probe("cache.push", t.elapsed());
            Ok(((layers, total), digest))
        });
        self.inflight = Some(PushInflight {
            handle,
            snap,
            completed_stage: None,
        });
        Ok(())
    }

    fn base_config(&mut self, image: &str) -> Result<crate::oci::ImageConfig> {
        let fetch = base_fetch_ref(image, self.resolve_base_digest(image).as_deref())?;
        block_on(crate::oci::pull_config(
            &fetch,
            &pull_creds(self.base_registry.as_ref(), image)?,
        ))
    }

    fn resolve_base_digest(&mut self, image: &str) -> Option<String> {
        base_digest(self.base_registry.as_ref(), image)
    }

    fn stage_sources(&mut self, sources: &[Rootfs], context: &Path) -> Result<()> {
        // Resolve source stages to their ext4s in first-use order. Guest devices are
        // assigned per boot, because large stages attach only a budget-sized subset.
        self.sources.clear();
        self.source_dev.clear();
        for s in sources {
            self.sources.push((s.label.clone(), self.stage_image(s)?));
        }
        self.context = Some(context.to_path_buf());
        Ok(())
    }

    fn stage_end(&mut self, fs: &Rootfs, final_key: Option<&str>) -> Result<()> {
        // Only the key the stage's last step actually pushed can be re-pushed below; without one
        // (no cache, an uncacheable stage, a stage whose last step never saved) there is nothing
        // to correct and no reason to bother the guest.
        let repushable = final_key
            .is_some_and(|k| self.last_saved_key.get(&fs.label).map(String::as_str) == Some(k));
        // Whether the shutdown's `cleanup` will still change the image. Asked before the
        // shutdown, because answering it needs the agent, which is reachable only as
        // `/proc/self/exe` — i.e. only while `/proc` is still one of the mountpoints cleanup is
        // about to drop. Exit 0 = yes, so the snapshot pushed mid-stage no longer describes the
        // image this stage hands on.
        let cleanup_changes_image = repushable
            && match self.session.as_ref() {
                None => false,
                Some(session) => {
                    let argv = [GUEST_AGENT.to_string(), "cleanup-pending".to_string()];
                    match block_on(session.exec(&argv, None, &self.output_sink)) {
                        // Only 1 rules out cleanup changes. Re-pushing an unchanged image is harmless.
                        Ok(code) => code != 1,
                        // A failed probe could leave a mid-stage snapshot under the final key.
                        // Re-push the finished image so a cache hit matches the export.
                        Err(_) => true,
                    }
                }
            };
        // The stage's last step always checkpoints (consuming its carry), but drop any remainder
        // so a fresh stage on this worker never inherits a stale carry.
        self.dirty_carry.remove(&fs.label);
        // Hand the stage's last cache push to the shared pool instead of blocking on its upload
        // here. The last step has no next instruction to overlap it, so joining it now would
        // stall this worker on the whole last-layer upload; parking it lets the worker move on
        // to the next DAG stage. A `FROM <stage>` fork joins it before diffing against its chunks
        // (join_pending); everything else drains at build end (PushPool's Drop). A COPY --from
        // consumer reads this stage's local image, not the registry, so it needs no join.
        if let Some(inf) = self.inflight.take() {
            self.pending.insert(fs.label.clone(), inf);
        }
        // The booted disk is the stage image, so shutdown writes need no commit step. Run the
        // guest shutdown steps while the VM is alive, then drain the dirty log. Because `cleanup`
        // is the last image mutation, the log isolates its changes without scanning the whole
        // image. Nothing runs after quiescence, so the drain needs no additional freeze.
        let mut drained_dirty = None;
        if let Some(mut session) = self.session.take() {
            self.record_stage_usage(&fs.label, &session);
            let t_fin = std::time::Instant::now();
            block_on(session.quiesce_for_shutdown());
            // Check for writes lost since the last checkpoint even when cleanup changed nothing.
            // With the cache disabled, this is the only check in a stage that never reboots.
            let drained = session.drain_dirty();
            let finished = block_on(session.finish());
            self.timings.probe("stage.finish", t_fin.elapsed());
            match drained {
                Ok(delta) => drained_dirty = cleanup_changes_image.then_some(delta),
                // Report the lost write first if shutdown also fails.
                Err(e) if e.is::<crate::run::LostGuestWrite>() => return Err(e),
                // Only costs a whole-image re-push below, so report and carry on.
                Err(e) if cleanup_changes_image => eprintln!(
                    "virtkit: build: could not read what the guest's shutdown changed ({e:#}) — \
                     re-pushing this stage's whole image"
                ),
                Err(e) => eprintln!(
                    "virtkit: build: could not check the stage image for lost writes ({e:#})"
                ),
            }
            finished?;
        }
        // The shutdown just dropped the ephemeral mountpoints and stubs from the image, so the
        // snapshot pushed for the last step — captured mid-stage, while they still had to exist —
        // no longer matches what this stage hands on. Re-push that key from the finished image:
        // a fully-cached restore would otherwise have to boot a guest to clean the mid-stage
        // one. `repushable` pinned this to the key the last step
        // already saved, so this can never publish content under a key not meant to hold it.
        if cleanup_changes_image && let Some(key) = final_key {
            // The mid-stage push for this key may still be uploading; let it land first so its
            // manifest cannot overwrite the one below.
            self.join_pending(&fs.label);
            // Diff against the snapshot being replaced rather than the previous step's, so the
            // re-push is a near-empty delta: `join_pending` records that digest but, unlike
            // `harvest_prev_push`, does not pin it as the parent. A failed push leaves none
            // recorded, and the older pinned digest still yields a complete manifest.
            let pushed = self
                .stage_last_digest
                .lock()
                .unwrap()
                .get(&fs.label)
                .cloned();
            let replacing = pushed.is_some();
            if let Some(digest) = pushed {
                self.parent_digest = Some(digest);
            }
            let t_repush = std::time::Instant::now();
            // The drained set is a delta against the mid-stage push, so use it only while that
            // push is pinned as the parent. Otherwise, or if the set is incomplete, `cache_save`
            // republishes the stage's full contents against the available parent.
            let published = match drained_dirty.filter(|_| replacing) {
                Some(delta) => self.repush_cleanup_delta(fs, key, delta)?,
                None => false,
            };
            if !published {
                self.cache_save(fs, key)?;
            }
            self.timings.probe("cache.repush", t_repush.elapsed());
        }
        if let Some(key) = final_key {
            self.record_completed_stage(&fs.label, key);
        }
        self.last_saved_key.remove(&fs.label);
        if let Some(tmp) = self.tmp_disk.take() {
            let _ = std::fs::remove_file(tmp);
        }
        if let Some(scratch) = self.scratch_disk.take() {
            let _ = std::fs::remove_file(scratch);
        }
        // The next stage starts a fresh cache lineage. Clear its attached sources, context,
        // and both cached-parent components so its first push cannot chain onto this stage.
        self.parent_digest = None;
        self.parent_layers = None;
        self.sources.clear();
        self.source_dev.clear();
        self.context = None;
        // Drop the per-stage image-kernel selection and its extracted boot scratch.
        self.stage_image_kernel = false;
        if let Some(boot) = self.image_kernel_boot.take() {
            let _ = std::fs::remove_file(&boot.kernel);
            let _ = std::fs::remove_file(&boot.initramfs);
        }
        Ok(())
    }

    fn set_output_sink(&mut self, sink: crate::guestexec::OutputSink) {
        self.output_sink = sink;
    }
    fn set_transfer_meter(&mut self, meter: Arc<crate::registry::TransferMeter>) {
        self.meter = Some(meter);
    }
    fn set_cancel(&mut self, cancel: CancellationToken) {
        self.cancel = Some(cancel);
    }
    fn stage_kernel(&mut self, image_kernel: bool) {
        self.stage_image_kernel = image_kernel;
        // A stale extraction from a prior stage on this worker must never leak in.
        if let Some(boot) = self.image_kernel_boot.take() {
            let _ = std::fs::remove_file(&boot.kernel);
            let _ = std::fs::remove_file(&boot.initramfs);
        }
    }
}

/// Host backend for the no-`RUN` subset (`FROM scratch` + `COPY`): each stage is a
/// real host directory, `COPY` is a host-side file copy, and the export is virtkit's
/// own pure-Rust ext4 builder ([`crate::ext4::build_from_dir`]) — no docker, no
/// buildkit, no `mke2fs`, no VM. `RUN` and `FROM <image>` need the microVM/OCI path
/// and error here. This is the end-to-end "Dockerfile → ext4 with only virtkit" PoC.
pub struct Host {
    /// Scratch root holding each stage's directory (`<scratch>/<stage>`).
    scratch: PathBuf,
    /// Build context root that `COPY <src>` (no `--from`) resolves against — set per
    /// stage by `stage_sources` before any instruction runs; `None` until then.
    context: Option<PathBuf>,
    /// stage label → its host directory.
    dirs: HashMap<String, PathBuf>,
}

impl Host {
    pub fn new(scratch: PathBuf) -> Self {
        Host {
            scratch,
            context: None,
            dirs: HashMap::new(),
        }
    }
    pub(super) fn stage_dir(&self, fs: &Rootfs) -> Result<PathBuf> {
        self.dirs
            .get(&fs.label)
            .cloned()
            .with_context(|| format!("no host dir for stage {:?}", fs.label))
    }
    fn fresh_dir(&mut self, stage: &str) -> Result<Rootfs> {
        let dir = self.scratch.join(label_slug(stage));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        self.dirs.insert(stage.to_string(), dir);
        Ok(Rootfs {
            label: stage.to_string(),
        })
    }
}

impl Executor for Host {
    fn from_image(&mut self, _stage: &str, image: &str) -> Result<Rootfs> {
        bail!(
            "host PoC builds only `FROM scratch`; base image {image:?} needs the OCI/microVM path"
        )
    }
    fn from_scratch(&mut self, stage: &str) -> Result<Rootfs> {
        self.fresh_dir(stage)
    }
    fn from_stage(&mut self, stage: &str, parent: &Rootfs) -> Result<Rootfs> {
        let parent_dir = self.stage_dir(parent)?;
        let fs = self.fresh_dir(stage)?;
        let dir = self.stage_dir(&fs)?;
        copy_tree(&parent_dir, &dir)?; // fork: copy the parent stage's tree
        Ok(fs)
    }
    fn pull(&mut self, image: &str) -> Result<Rootfs> {
        bail!("host PoC: `--from={image}` (external image) needs the OCI path")
    }
    fn context_source(&mut self, name: &str, dir: &Path) -> Result<Rootfs> {
        // No packing needed: this backend copies host-to-host, so the context directory
        // *is* the source tree (registered under the same label the microVM backend uses).
        let label = context_source_label(name);
        self.dirs.insert(label.clone(), dir.to_path_buf());
        Ok(Rootfs { label })
    }
    fn run(
        &mut self,
        _fs: &Rootfs,
        cmd: &Cmdline,
        heredoc: Option<&str>,
        _mounts: &[ResolvedMount<'_>],
        _state: &ShellState,
    ) -> Result<()> {
        bail!(
            "host PoC does not execute RUN ({}) — that needs the microVM executor",
            heredoc.map_or_else(|| render_cmd(cmd), str::to_string)
        )
    }
    fn stage_sources(&mut self, _sources: &[Rootfs], context: &Path) -> Result<()> {
        self.context = Some(context.to_path_buf());
        Ok(())
    }
    fn copy(&mut self, fs: &Rootfs, op: &Copy, from: Option<&Rootfs>, workdir: &str) -> Result<()> {
        let src_root = match from {
            Some(r) => self.stage_dir(r)?,
            None => self
                .context
                .clone()
                .context("internal: copy before stage_sources set the context")?,
        };
        let dest_root = self.stage_dir(fs)?;
        // A relative dest is resolved against the active WORKDIR (Docker semantics), then
        // under the rootfs root; a trailing '/' or multiple sources mean dest is a directory.
        let rdest = resolve_copy_dest(&op.dest, workdir);
        let dest = dest_root.join(rdest.trim_start_matches('/'));
        let dest_is_dir = rdest.ends_with('/') || op.sources.len() > 1;
        for s in &op.sources {
            // sources resolve under the source root like dest does under the rootfs
            // root — an absolute source (the COPY --from=<stage> idiom) must not
            // escape to the host (`join` would replace the root with it).
            let rel = s.trim_start_matches('/');
            let src = src_root.join(rel.strip_prefix("./").unwrap_or(rel));
            if src.is_dir() {
                // Docker copies the *contents* of a directory source into dest.
                std::fs::create_dir_all(&dest)
                    .with_context(|| format!("creating {}", dest.display()))?;
                copy_tree(&src, &dest)?;
            } else {
                let target = if dest_is_dir {
                    dest.join(src.file_name().context("COPY source has no file name")?)
                } else {
                    dest.clone()
                };
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p)
                        .with_context(|| format!("creating {}", p.display()))?;
                }
                std::fs::copy(&src, &target)
                    .with_context(|| format!("copy {} -> {}", src.display(), target.display()))?;
            }
        }
        Ok(())
    }
    fn workdir(&mut self, fs: &Rootfs, dir: &str, _owner: Option<&str>) -> Result<()> {
        // Owned by the invoking user, like everything this backend writes.
        let path = self.stage_dir(fs)?.join(dir.trim_start_matches('/'));
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))
    }
    fn export_ext4(&mut self, fs: &Rootfs, out: &Path, format: ImageFormat) -> Result<Exported> {
        let dir = self.stage_dir(fs)?;
        // The exported image has to be a function of the staged tree alone. `std::fs::copy`
        // does not carry an mtime across and a freshly created directory carries the clock,
        // so without this the wall-clock second of the build leaks into the image's inode
        // timestamps (`build_from_dir` reads them from the tree) — making two builds of one
        // tree differ whenever they fall either side of a tick.
        stamp_epoch_tree(&dir)?;
        match format {
            ImageFormat::Raw => {
                crate::ext4::build_from_dir(&dir, out)?;
                Exported::raw(out)
            }
            ImageFormat::Qcow2 => {
                // The test-only host backend can afford to import the ext4 builder's raw file.
                let raw = out.with_extension("raw.tmp");
                crate::ext4::build_from_dir(&dir, &raw)?;
                let size = std::fs::metadata(&raw)?.len();
                let mut w = crate::qcow2::Qcow2Writer::create(out, size, 0o666)?;
                let imported = w.import_raw(&raw);
                let _ = std::fs::remove_file(&raw);
                imported?;
                Ok(Exported::Qcow2(w))
            }
        }
    }
}

/// Set the atime and mtime of every entry in the tree at `path` — the root included — to
/// the epoch, so the mtimes the ext4 builder reads out of the tree are a function of its
/// shape and not of when the build ran.
fn stamp_epoch_tree(path: &Path) -> Result<()> {
    // `symlink_metadata` (not `metadata`) and `AT_SYMLINK_NOFOLLOW` keep both the walk and
    // the stamp on the link itself: a symlink's own mtime is what the ext4 builder reads for
    // it, and a staged tree can hold an absolute symlink copied verbatim out of the build
    // context — following one would leave the scratch dir and zero a *host* file's mtime.
    // Re-resolving the path per syscall is safe here only because nothing else writes the
    // scratch stage dir while the export runs — `read_dir` would follow a symlink swapped in
    // for a directory. `File::set_times` cannot do this job: there is no fd for a symlink.
    if std::fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .is_dir()
    {
        for entry in
            std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?
        {
            stamp_epoch_tree(&entry?.path())?;
        }
    }
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("{} has an interior NUL", path.display()))?;
    let epoch = [libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; 2];
    // SAFETY: `cpath` is a valid NUL-terminated path and `epoch` a 2-element timespec array,
    // both alive across the call; utimensat returns 0 or -1 with errno set.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            epoch.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("stamping {}", path.display()));
    }
    Ok(())
}

/// Recursively copy the *contents* of `src` into `dst` (files, dirs, symlinks).
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    for entry in std::fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            std::fs::create_dir_all(&to)?;
            copy_tree(&from, &to)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(&from)?;
            let _ = std::fs::remove_file(&to);
            std::os::unix::fs::symlink(&target, &to)?;
        } else {
            std::fs::copy(&from, &to)
                .with_context(|| format!("copy {} -> {}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::stage_label;
    // Temp dirs are minted over in `build`'s tests, so the tags here share one namespace with
    // the tags there — keep any tag added here distinct from both.
    use crate::build::tests::{plan_one, tmpdir};

    /// A RUN's guest command, heredoc script or not, run here under the host's `/bin/sh`: the
    /// script runs verbatim in the WORKDIR, without seeing the variable that carried it.
    #[test]
    fn a_run_invocation_runs_its_script_verbatim_in_the_workdir() {
        let dir = tmpdir("run-invocation");
        let run = |shell: &str, heredoc: bool, workdir: &str| {
            let state = ShellState {
                workdir: workdir.into(),
                env: vec![("GREETING".into(), "hi there".into())],
                ..ShellState::default()
            };
            let (argv, env) = run_invocation(shell, heredoc, &state);
            let out = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .envs(env.iter().map(|e| e.split_once('=').unwrap()))
                .output()
                .unwrap();
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let wd = dir.join("made").to_string_lossy().into_owned();
        let script = "echo \"$GREETING\" '$GREETING' `echo tick` \"${VK_RUN_SCRIPT-unset}\"\n\
                      pwd\n";
        for heredoc in [false, true] {
            assert_eq!(
                run(script, heredoc, &wd),
                (Some(0), format!("hi there $GREETING tick unset\n{wd}\n")),
                "heredoc: {heredoc}"
            );
        }
        // a heredoc script may be empty, and its exit status is the step's
        assert_eq!(run("", true, &wd), (Some(0), String::new()));
        assert_eq!(
            run("echo a\nexit 3\necho b\n", true, &wd),
            (Some(3), "a\n".into())
        );
        // a WORKDIR that cannot be entered runs nothing
        let blocked = dir.join("file");
        std::fs::write(&blocked, "").unwrap();
        let blocked = blocked.join("sub").to_string_lossy().into_owned();
        for heredoc in [false, true] {
            let (code, out) = run("echo ran", heredoc, &blocked);
            assert!(
                code != Some(0) && out.is_empty(),
                "heredoc: {heredoc}: {out}"
            );
        }
    }

    /// RUN passes ENV and ARG values verbatim through the environment, keeping
    /// their assignments out of the logged argv.
    #[test]
    fn a_run_invocation_passes_env_and_arg_in_its_environment() {
        let value = "it's \"$HOME\" `x`\nline two";
        let state = ShellState {
            env: vec![
                ("TOKEN".into(), "s3cr3t-env".into()),
                ("SHADOWED".into(), "env".into()),
                ("ODD".into(), value.into()),
                // reserved and unexportable names must not fail the step
                ("a.b".into(), "dotted".into()),
                ("PPID".into(), "1".into()),
                // the shell must start even when PATH omits /bin
                ("PATH".into(), "/nonexistent".into()),
                // the heredoc must leave the step's VK_RUN_SCRIPT intact
                ("VK_RUN_SCRIPT".into(), "mine".into()),
            ],
            build_args: vec![
                ("PASS".into(), "s3cr3t-arg".into()),
                ("SHADOWED".into(), "arg".into()),
            ],
            workdir: "/".into(),
            ..ShellState::default()
        };
        let script = "printf '%s|' \"$TOKEN\" \"$PASS\" \"$SHADOWED\" \"$ODD\" \"$PATH\" \\\n\
                      \"$VK_RUN_SCRIPT\" \"${VK_RUN_SCRIPT_-unset}\"\n";
        for heredoc in [false, true] {
            let (argv, env) = run_invocation(script, heredoc, &state);
            assert_eq!(argv[0], "/bin/sh");
            assert!(argv.iter().all(|a| !a.contains("s3cr3t")), "{argv:?}");
            assert_eq!(env[0], "TOKEN=s3cr3t-env");
            assert_eq!(env[7], "PASS=s3cr3t-arg");
            // match the guest's order so the last value wins
            let mut cmd = std::process::Command::new(&argv[0]);
            cmd.args(&argv[1..]).env_clear();
            for e in &env {
                let (k, v) = e.split_once('=').unwrap();
                cmd.env(k, v);
            }
            let out = cmd.output().unwrap();
            assert_eq!(
                (
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout).as_ref()
                ),
                (
                    Some(0),
                    format!("s3cr3t-env|s3cr3t-arg|arg|{value}|/nonexistent|mine|unset|").as_str()
                ),
                "heredoc: {heredoc}"
            );
        }
    }

    /// Only shell-form RUN uses `/bin/sh`. Both forms receive ENV and ARG.
    #[test]
    fn an_exec_form_run_starts_its_program_without_a_shell() {
        let state = ShellState {
            env: vec![("MARK".into(), "it's $HOME".into())],
            build_args: vec![("VERSION".into(), "1".into())],
            workdir: "/srv/app".into(),
            shell: vec!["/bin/bash".into(), "-c".into()],
            ..ShellState::default()
        };
        let argv: Vec<String> = ["/tools/busybox", "echo", "$MARK", "two words"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            run_command(&Cmdline::Exec(argv.clone()), false, &state),
            (
                argv,
                vec!["MARK=it's $HOME".to_string(), "VERSION=1".to_string()],
                Some("/srv/app".to_string())
            )
        );
        let (argv, env, dir) = run_command(&Cmdline::Shell("true".into()), false, &state);
        assert_eq!(argv[..2], ["/bin/sh", "-c"]);
        assert_eq!((env.len(), dir), (2, None));
    }

    #[test]
    fn oom_during_needs_a_kill_in_the_step() {
        assert_eq!(oom_during(Some(2), Some(2)), Some(false));
        assert_eq!(oom_during(Some(2), Some(3)), Some(true));
        assert_eq!(oom_during(Some(2), None), None);
        assert_eq!(oom_during(None, Some(3)), None);
    }

    #[test]
    fn a_step_failure_is_classified_transport_then_oom_then_content() {
        let io = |kind| anyhow::Error::new(std::io::Error::new(kind, "x"));
        let kind = |e: &anyhow::Error| {
            e.chain()
                .find_map(|c| c.downcast_ref::<std::io::Error>())
                .map(std::io::Error::kind)
        };
        let fail = |before, after: Option<u64>, teardown| {
            step_failure(before, move || after, "RUN exited 1: x".into(), teardown)
        };
        use std::io::ErrorKind::{BrokenPipe, OutOfMemory, TimedOut};
        // teardown I/O errors skip the second reading
        let e = step_failure(Some(1), || panic!("asked"), "f".into(), Err(io(BrokenPipe)));
        assert_eq!(kind(&e), Some(BrokenPipe));
        assert_eq!(kind(&fail(Some(1), Some(2), Ok(()))), Some(OutOfMemory));
        assert_eq!(kind(&fail(Some(1), None, Ok(()))), Some(TimedOut));
        assert_eq!(kind(&fail(None, None, Ok(()))), None);
        let e = fail(
            Some(1),
            Some(1),
            Err(anyhow::anyhow!("could not unmount /m")),
        );
        assert_eq!(kind(&e), None);
        assert!(format!("{e:#}").contains("could not unmount /m"), "{e:#}");
    }

    #[test]
    fn mounts_come_down_in_the_reverse_of_their_setup() {
        let s = |v: &str| v.to_string();
        let (scratch, dev, a, b, t) = (s("/scratch"), s("/mnt/m-0"), s("/a"), s("/b"), s("/t"));
        let order = teardown_order(
            Some(&scratch),
            [(Some(&dev), &a), (None, &b)].into_iter(),
            [&t].into_iter(),
        );
        assert_eq!(order, [&t, &b, &a, &dev, &scratch]);
    }

    /// A base image on the registry's host is asked for with its credential, resolved at each
    /// pull so a renewal is seen; an image anywhere else, anonymously.
    #[test]
    fn a_base_on_the_registrys_host_is_pulled_with_its_credential() {
        let dir = tmpdir("base-creds");
        let mut rg = crate::config::Registry::for_share(
            "reg.example.com/ci".into(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        rg.node_access = Some(crate::registry_access::testutil::held(
            &dir,
            "vkt_node",
            u64::MAX,
        ));
        let token = |image: &str| {
            base_creds(Some(&rg), image)
                .unwrap()
                .map(|c| c.token.unwrap_or_default())
        };
        assert_eq!(
            token("reg.example.com/images/base:1").as_deref(),
            Some("vkt_node")
        );
        let pinned = format!("reg.example.com/images/base@sha256:{}", "0".repeat(64));
        assert_eq!(token(&pinned).as_deref(), Some("vkt_node"));
        assert_eq!(token("docker.io/library/alpine:3"), None);
        assert_eq!(token("alpine"), None);
        assert_eq!(token("reg.example.com:5000/images/base:1"), None);
        crate::registry_access::testutil::held(&dir, "vkt_renewed", u64::MAX);
        assert_eq!(
            token("reg.example.com/images/base:1").as_deref(),
            Some("vkt_renewed")
        );
        assert!(
            base_creds(None, "reg.example.com/images/base:1")
                .unwrap()
                .is_none()
        );
        // Expired: the pull fails saying so, rather than going anonymously.
        crate::registry_access::testutil::held(&dir, "vkt_late", vk_peer::now_secs());
        assert!(base_creds(Some(&rg), "reg.example.com/images/base:1").is_err());
        assert_eq!(token_free(&rg), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pinned images return their digest without a registry request on any host.
    /// An expired credential still fails resolution on the configured registry's host.
    #[test]
    fn base_image_digest_takes_a_pinned_digest_as_is() {
        let dir = tmpdir("base-image-digest");
        let mut rg = crate::config::Registry::for_share(
            "reg.example.com/ci".into(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        rg.node_access = Some(crate::registry_access::testutil::held(
            &dir,
            "vkt_node",
            u64::MAX,
        ));
        let digest = format!("sha256:{}", "0".repeat(64));
        for image in [
            format!("reg.example.com/images/base:1@{digest}"),
            format!("alpine@{digest}"),
        ] {
            let got = block_on(base_image_digest(Some(&rg), &image)).unwrap();
            assert_eq!(got, digest, "{image}");
        }
        crate::registry_access::testutil::held(&dir, "vkt_late", vk_peer::now_secs());
        let pinned = format!("reg.example.com/images/base@{digest}");
        let err = block_on(base_image_digest(Some(&rg), &pinned)).unwrap_err();
        assert!(format!("{err:#}").contains("the credential for"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Another host's image under an expired token: still anonymous, never an error.
    fn token_free(rg: &crate::config::Registry) -> Option<String> {
        base_creds(Some(rg), "ghcr.io/o/i:1")
            .unwrap()
            .and_then(|c| c.token)
    }

    /// A restore through a worker adds to the build's one lease, which outlives the worker and
    /// goes with the last of the build's backends.
    #[test]
    fn the_build_lease_outlives_its_workers() {
        let dir = tmpdir("build-lease");
        let root = dir.join("store");
        let registry = crate::config::Registry::for_share(
            root.display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let ext4 = dir.join("base.ext4");
        std::fs::write(&ext4, vec![0x5au8; 1 << 20]).unwrap();
        crate::registry::push_ext4(&registry, CACHE_REPO, "lease-t1", &ext4, "generic").unwrap();
        let ex = MicroVm::new(
            PathBuf::new(),
            PathBuf::new(),
            dir.clone(),
            BuildCpus::Fixed(1),
            "1G".into(),
            Some(registry.clone()),
            crate::build::BuildNet::None,
            false,
            false,
            None,
            dir.join(crate::run::NET_BYTES),
            None,
            Arc::new(Timings::new()),
        );
        let worker = ex.worker();
        let (view, _, lazy) = worker
            .restore_cached(&registry, "lease-t1", "s", "s")
            .unwrap()
            .expect("cached");
        assert!(lazy && view.extension().is_some_and(|e| e == "vk_ro_img"));
        let leases = || std::fs::read_dir(root.join("leases")).unwrap().count();
        assert_eq!(leases(), 1);
        // Every guest of the build gets the store the view was made over, whatever took its
        // path since.
        let made_over = vk_fs::Dir::open(&root).unwrap();
        let away = dir.join("away");
        std::fs::rename(&root, &away).unwrap();
        std::fs::create_dir(&root).unwrap();
        let held = ex.chunk_dirs.lock().unwrap().open(&view, &root).unwrap();
        assert!(held.same(&made_over).unwrap());
        std::fs::remove_dir(&root).unwrap();
        std::fs::rename(&away, &root).unwrap();
        drop(worker);
        assert_eq!(leases(), 1, "the build still holds it");
        // A stage's last push outlives the build's backends, and may read those blobs until the
        // pool that waits for it has it back.
        let (tx, rx) = std::sync::mpsc::channel::<PushSlot>();
        let (tell, told) = std::sync::mpsc::channel();
        let dir_of_leases = root.join("leases");
        ex.pending.insert(
            "s".into(),
            PushInflight {
                handle: std::thread::spawn(move || {
                    // Taken out of its slot by the pool's end alone, which then waits for this.
                    let slot = rx.recv().unwrap();
                    while slot.lock().unwrap().is_some() {
                        std::thread::yield_now();
                    }
                    let leased = std::fs::read_dir(dir_of_leases).unwrap().count();
                    tell.send(leased).unwrap();
                    Ok(((Vec::new(), 0), String::new()))
                }),
                snap: dir.join("pending"),
                completed_stage: None,
            },
        );
        let pool = Arc::clone(&ex.pending);
        // Sent before anything can fail: the push ends once it has it, and the pool waits for it.
        tx.send(pool.slot("s").unwrap()).unwrap();
        drop(ex);
        assert_eq!(leases(), 1, "a push is under way");
        drop(pool);
        assert_eq!(told.recv(), Ok(1), "while the pool waited for it");
        assert_eq!(leases(), 0);
    }

    /// Copy the store `from` to `to`, every byte its blobs decode to another one: same names,
    /// same lengths, nothing a reader of chunks can tell.
    fn copy_altered(from: &Path, to: &Path) {
        std::fs::create_dir(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let to = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_altered(&entry.path(), &to);
            } else {
                let mut bytes = std::fs::read(entry.path()).unwrap();
                let zstd = bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
                if zstd {
                    bytes = zstd::decode_all(&bytes[..]).unwrap();
                }
                bytes.iter_mut().for_each(|b| *b ^= 0x5a);
                if zstd {
                    bytes = vk_registry::zstd_with_size(&bytes).unwrap();
                }
                std::fs::write(&to, bytes).unwrap();
            }
        }
    }

    /// The host reads a stage's image from the store the build restored it from, as its guests
    /// do, when another has its path by then: what is exported, pushed or looked up in it is
    /// what was built.
    #[test]
    fn the_host_reads_the_store_a_stage_was_restored_from() {
        let dir = vk_testtmp::Scratch::dir("vk-exec-held-store");
        let ext4 = dir.join("img.ext4");
        let files = dir.join("files");
        std::fs::create_dir(&files).unwrap();
        // Noise, which the store keeps raw, and the filesystem around it, which it compresses.
        let mut noise = 1u64;
        let content: Vec<u8> = (0..4 << 20)
            .map(|_| {
                noise ^= noise << 13;
                noise ^= noise >> 7;
                noise ^= noise << 17;
                noise.to_be_bytes()[0]
            })
            .collect();
        std::fs::write(files.join("f"), content).unwrap();
        // The marker of a stage saved before its end.
        std::fs::create_dir(files.join(".virtkit-ephemeral")).unwrap();
        crate::ext4::build_from_dir_root_owned(&files, 0, &ext4).unwrap();
        let bytes = std::fs::read(&ext4).unwrap();
        let last = bytes.len() - 4096;
        let (root, away) = (dir.join("store"), dir.join("away"));
        std::fs::create_dir(&root).unwrap();
        let registry = crate::config::Registry::for_share(
            root.to_str().unwrap().into(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        crate::registry::push_ext4(&registry, CACHE_REPO, "held", &ext4, "generic").unwrap();
        let mut ex = MicroVm::new(
            PathBuf::new(),
            PathBuf::new(),
            dir.to_path_buf(),
            BuildCpus::Fixed(1),
            "1G".into(),
            Some(registry.clone()),
            crate::build::BuildNet::None,
            false,
            false,
            None,
            dir.join(crate::run::NET_BYTES),
            None,
            Arc::new(Timings::new()),
        );
        let fs = Rootfs { label: "s".into() };
        // Each export takes the stage's image: restored for each, before the store goes.
        for (n, (format, written)) in [
            (ImageFormat::Raw, false),
            (ImageFormat::Raw, true),
            (ImageFormat::Qcow2, false),
            (ImageFormat::Qcow2, true),
        ]
        .into_iter()
        .enumerate()
        {
            ex.cache_restore(&fs, "held").unwrap();
            let image = ex.stage_image(&fs).unwrap();
            let mut want = bytes.clone();
            if written {
                // The overlay then holds something of its own, and is flattened.
                let ok = std::process::Command::new("qemu-io")
                    .args(["-c", &format!("write -P 119 {last} 4096")])
                    .arg(&image)
                    .output()
                    .unwrap()
                    .status
                    .success();
                assert!(ok, "qemu-io write");
                want[last..].fill(119);
            }
            std::fs::rename(&root, &away).unwrap();
            copy_altered(&away, &root);
            let whole = [(0, want.len() as u64)];
            let raw = dir.join("ref.raw");
            std::fs::write(&raw, &want).unwrap();
            let reference = dir.join(format!("ref{n}.qcow2"));
            crate::qcow2::create_overlay(&reference, &raw).unwrap();
            let differ = content_diff(&reference, &image, &whole, &ex.held_dirs()).unwrap();
            assert!(differ.is_empty(), "{differ:?}");
            // Read by path, the image is the other store's: the test's own check.
            let by_path = content_diff(&reference, &image, &whole, &ChunkDirs::default());
            assert!(!by_path.unwrap().is_empty());
            assert!(ex.restored_mid_stage(&fs));
            assert!(
                crate::ext4_read::Ext4Reader::open(&image).is_err(),
                "not an ext4 by path"
            );
            let out = dir.join(format!("out{n}"));
            ex.export_ext4(&fs, &out, format).unwrap().finish().unwrap();
            let mut got = vec![0; want.len()];
            vk_disk::diskimg::DiskImage::open(&out)
                .unwrap()
                .read_exact_at(&mut got, 0)
                .unwrap();
            // The export resets the superblock's times and counters, which this leaves alone.
            assert!(got[4096..] == want[4096..], "{format:?} written={written}");
            std::fs::remove_dir_all(&root).unwrap();
            std::fs::rename(&away, &root).unwrap();
        }
    }

    #[test]
    fn a_scratch_stage_has_the_headroom_of_any_other() {
        let dir = tmpdir("scratch-headroom");
        let mut ex = MicroVm::new(
            PathBuf::new(),
            PathBuf::new(),
            dir.clone(),
            BuildCpus::Fixed(1),
            "1G".into(),
            None,
            crate::build::BuildNet::None,
            false,
            false,
            None,
            dir.join(crate::run::NET_BYTES),
            None,
            Arc::new(Timings::new()),
        );
        ex.from_scratch("s").unwrap();
        // s_free_blocks_count_lo, in the superblock 1024 bytes in.
        let mut sb = [0u8; 4];
        let f = std::fs::File::open(ex.image_path("s")).unwrap();
        std::os::unix::fs::FileExt::read_exact_at(&f, &mut sb, 0x400 + 0x0c).unwrap();
        assert!(u64::from(u32::from_le_bytes(sb)) >= STAGE_FREE_BLOCKS);
    }

    #[test]
    fn completed_stages_are_recorded_after_restore_or_successful_upload() {
        let dir = tmpdir("completed-stage");
        let root = dir.join("store");
        let store = vk_registry::Store::new(root.clone()).unwrap();
        let registry = crate::config::Registry::for_share(
            root.display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let mut ex = MicroVm::new(
            PathBuf::new(),
            PathBuf::new(),
            dir.clone(),
            BuildCpus::Fixed(1),
            "1G".into(),
            Some(registry),
            crate::build::BuildNet::None,
            false,
            false,
            None,
            dir.join(crate::run::NET_BYTES),
            None,
            Arc::new(Timings::new()),
        );
        let body = br#"{"artifactType":"application/vnd.wallix.microvm.bundle","layers":[]}"#;
        let key = Ns::Snap.key(&format!("{:064x}", 1));
        let digest = store
            .put_manifest(
                CACHE_REPO,
                &key,
                "application/vnd.oci.image.manifest.v1+json",
                body,
            )
            .unwrap();
        assert_eq!(store.stats().unwrap().completed_stages, 0);

        // A cached restore has no upload to wait on.
        ex.record_stage_digest("restored", &digest);
        ex.stage_end(
            &Rootfs {
                label: "restored".into(),
            },
            Some(&key),
        )
        .unwrap();
        assert_eq!(store.stats().unwrap().completed_stages, 1);

        // Stage end must not block on an outstanding upload. The pool records the
        // stage only once that upload has returned its immutable digest.
        let key = format!("snap-{:064x}", 2);
        let (tx, rx) = std::sync::mpsc::channel();
        let pushed = digest.clone();
        ex.inflight = Some(PushInflight {
            handle: std::thread::spawn(move || {
                rx.recv_timeout(std::time::Duration::from_secs(60)).unwrap();
                Ok(((Vec::new(), 0), pushed))
            }),
            snap: dir.join("pending"),
            completed_stage: None,
        });
        ex.stage_end(
            &Rootfs {
                label: "uploaded".into(),
            },
            Some(&key),
        )
        .unwrap();
        assert_eq!(store.stats().unwrap().completed_stages, 1);
        tx.send(()).unwrap();
        ex.join_pending("uploaded");
        assert_eq!(store.stats().unwrap().completed_stages, 2);

        ex.inflight = Some(PushInflight {
            handle: std::thread::spawn(|| anyhow::bail!("upload failed")),
            snap: dir.join("failed"),
            completed_stage: None,
        });
        ex.stage_end(
            &Rootfs {
                label: "failed".into(),
            },
            Some(&format!("snap-{:064x}", 3)),
        )
        .unwrap();
        // The build-wide drain takes the same path as a dependent stage's join.
        drop(ex);
        assert_eq!(store.stats().unwrap().completed_stages, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `base_cache_key` must actually fold in `CACHE_KEY_VERSION`, not just carry it in a
    /// doc comment — mirrors `build::tests::hash_key_is_salted_by_the_cache_key_version`
    /// for this crate's other root cache key: a change that silently stopped salting it
    /// would leave old, possibly-corrupt base-image cache entries resolving forever. The
    /// reference hash folds in the namespace label, so the version salt is the only
    /// difference between the two — and dropping it is the only way they can agree.
    #[test]
    fn base_cache_key_is_salted_by_the_cache_key_version() {
        use sha2::{Digest, Sha256};
        let unsalted = {
            let mut h = Sha256::new();
            h.update(b"base\n");
            h.update(b"FROM image ");
            h.update(b"alpine:3.20");
            Ns::Base.key(&super::super::hex(&h.finalize()))
        };
        assert_ne!(base_cache_key("alpine:3.20"), unsalted);
    }

    /// A pinned `FROM` resolves to its own digest, so the build hashes `IMAGE@DIGEST@DIGEST`.
    /// `vk image-cache` must list and remove that same tag.
    #[test]
    fn pinned_base_key_names_the_tag_a_build_caches() {
        use super::super::CACHE_KEY_VERSION;
        use sha2::{Digest, Sha256};
        let digest = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc";
        let image = format!("alpine:3.20@{digest}");
        let key = pinned_base_key(&image).unwrap();
        assert_eq!(key, base_image_key(&image, Some(digest)));
        let mut h = Sha256::new();
        h.update(format!("{CACHE_KEY_VERSION}\nbase\nFROM image {image}@{digest}").as_bytes());
        let hex = super::super::hex(&h.finalize());
        assert_eq!(key, format!("base-g{CACHE_KEY_VERSION}-{hex}"));
        // A real generation-7 store held this tag. After a version bump, the assertion
        // above still checks the format.
        if CACHE_KEY_VERSION == 7 {
            assert_eq!(
                key,
                "base-g7-c274352f4ddb54d4b61809b07a32fb516cde274dfced6e319ef2369e0ca2c1a6"
            );
        }
        assert!(pinned_base_key("alpine:3.20").is_err());
        assert!(pinned_base_key("not a reference").is_err());
    }

    // `DryRun` never overrides `check_build_failure`/`report_build_failure`, so it exercises
    // the `Executor` trait's own defaults — a backend with no remote vk-registry (dry-run,
    // planning, or a plain local build) must never see a memoized failure and must accept
    // reporting one as a silent no-op, not an error.
    #[test]
    fn a_backend_without_a_remote_registry_never_memoizes_a_build_failure() {
        let mut ex = DryRun::new();
        assert!(
            ex.check_build_failure("some-key").is_none(),
            "the default check must never claim a memoized failure"
        );
        ex.report_build_failure("some-key", "boom"); // must not panic
    }

    #[test]
    fn a_base_digest_is_resolved_once_per_process() {
        // Every key computation over one `build:` unit — addressing it, building it, and
        // `vk list --stale` re-checking it — goes through this memo, so each base costs one
        // registry request per process. A failure is remembered too, and that is the part
        // that matters: keying by the bare ref for one computation and by a digest for the
        // next would give one set of sources two keys. Refs unique to this test, since the
        // memo is process-wide and tests share it.
        let hit = "vk-memo-test/hit:1";
        assert_eq!(
            memoized_digest(hit, || Some("sha256:aa".to_string())),
            Some("sha256:aa".to_string())
        );
        assert_eq!(
            memoized_digest(hit, || panic!("resolved a second time")),
            Some("sha256:aa".to_string())
        );
        let miss = "vk-memo-test/miss:1";
        assert_eq!(memoized_digest(miss, || None), None);
        assert_eq!(
            memoized_digest(miss, || panic!("re-resolved a failure")),
            None
        );
    }

    // Which sources a COPY filters through a `.dockerignore` rides entirely on this predicate:
    // read a stage or an image as a context and the copy would drop files the key counted, read
    // a context as a stage and it would copy files the key never saw.
    #[test]
    fn is_context_source_only_matches_a_named_context_label() {
        let fs = |label: &str| Rootfs {
            label: label.to_string(),
        };
        assert!(is_context_source(&fs(&context_source_label("shared"))));
        // A stage — bare, or prefixed by its build unit — is a committed rootfs, not a context.
        assert!(!is_context_source(&fs("build")));
        assert!(!is_context_source(&fs("web:build")));
        // Nor is one of two stages of one name, whatever the name.
        let twice = "FROM scratch AS context\nFROM scratch AS context\n";
        let plan = plan_one(twice, &Default::default());
        for idx in 0..2 {
            assert!(!is_context_source(&fs(&stage_label(&plan, idx))));
        }
        // Nor is an external image, even one whose ref itself starts with `context/`.
        assert!(!is_context_source(&fs(&image_source_label(
            "context/shared:16"
        ))));
    }

    #[test]
    fn source_dev_shifts_to_vdc_with_out_disk() {
        // No --disk: rootfs is vda, sources start at vdb.
        assert_eq!(source_dev_path(0, false), "/dev/vdb");
        assert_eq!(source_dev_path(1, false), "/dev/vdc");
        // --disk: the target disk takes vdb, so sources shift one later to vdc+.
        assert_eq!(source_dev_path(0, true), "/dev/vdc");
        assert_eq!(source_dev_path(1, true), "/dev/vdd");
    }

    #[test]
    fn coalesce_merges_touching_and_overlapping() {
        assert_eq!(
            coalesce_ranges(vec![(10, 5), (0, 4), (4, 6), (100, 0), (15, 5)]),
            vec![(0, 20)] // 0-4, 4-10, 10-15, 15-20 all touch; empty dropped
        );
        assert_eq!(
            coalesce_ranges(vec![(0, 4), (10, 4), (6, 2)]),
            vec![(0, 4), (6, 2), (10, 4)] // gaps preserved
        );
    }

    #[test]
    fn subtract_isolates_the_uncovered_parts() {
        // a fully covered by b → nothing missed
        assert!(subtract_ranges(&[(0, 10)], &[(0, 20)]).is_empty());
        // a disjoint from b → all of a missed
        assert_eq!(subtract_ranges(&[(0, 10)], &[(20, 5)]), vec![(0, 10)]);
        // b carves a hole in the middle and clips an edge
        assert_eq!(
            subtract_ranges(&[(0, 100)], &[(10, 10), (50, 10)]),
            vec![(0, 10), (20, 30), (60, 40)]
        );
        // the newly-allocated-minus-dirty case: dirty covered the first cluster only
        assert_eq!(
            subtract_ranges(&[(0, 65536), (65536, 65536)], &[(0, 65536)]),
            vec![(65536, 65536)]
        );
    }

    #[test]
    fn merge_dirty_lets_writes_win() {
        let cl = 65536u64;
        // base wrote clusters 0 and 1; newer discards 1 and 2 and writes 3.
        let base = (vec![(0, cl), (cl, cl)], vec![]);
        let newer = (vec![(3 * cl, cl)], vec![(cl, cl), (2 * cl, cl)]);
        let (written, discarded) = merge_dirty(base, newer);
        // 0,1,3 are written (1 stays written despite the newer discard); only 2 is a hole.
        assert_eq!(written, vec![(0, 2 * cl), (3 * cl, cl)]);
        assert_eq!(discarded, vec![(2 * cl, cl)]);

        // A write of a cluster discarded in the other set keeps it written, not holed.
        let base = (vec![], vec![(0, cl)]);
        let newer = (vec![(0, cl)], vec![]);
        assert_eq!(merge_dirty(base, newer), (vec![(0, cl)], vec![]));
    }

    #[test]
    fn cleanup_delta_splits_writes_and_frees() {
        let cl = 65536u64;
        // The parent held clusters 0-1. Shutdown wrote cluster 2, then wrote and freed cluster 3.
        let data = vec![(0, 3 * cl)]; // clusters 0,1,2 hold bytes
        let zero = vec![(3 * cl, cl)]; // cluster 3 is an explicit hole
        let prev = vec![(0, 2 * cl)]; // parent had 0,1
        let written = vec![(2 * cl, cl)];
        let discarded = vec![(3 * cl, cl)];
        let (dirty, holes) = cleanup_delta(&data, &zero, &prev, &written, &discarded).unwrap();
        // Cluster 2 is data; freed cluster 3 is a hole.
        assert_eq!(dirty, vec![(2 * cl, cl)]);
        assert_eq!(holes, vec![(3 * cl, cl)]);
    }

    #[test]
    fn cleanup_delta_falls_back_on_an_unreported_allocation() {
        let cl = 65536u64;
        // The image allocated cluster 2, but the dirty log omits its write. Report the cluster
        // so the caller republishes the whole image.
        let data = vec![(0, 3 * cl)];
        let zero = vec![];
        let prev = vec![(0, 2 * cl)];
        let written = vec![];
        let discarded = vec![];
        assert_eq!(
            cleanup_delta(&data, &zero, &prev, &written, &discarded),
            Err(vec![(2 * cl, cl)])
        );
    }

    #[test]
    fn resolve_build_cpus_prefers_configured_over_host() {
        // A configured positive value wins, honoured uncapped and however many stages run.
        assert_eq!(resolve_build_cpus(Some(8), 4), BuildCpus::Fixed(8));
        assert_eq!(resolve_build_cpus(Some(64), 8), BuildCpus::Fixed(64));
        assert_eq!(BuildCpus::Fixed(64).for_active(6), 64);
        // Unset or zero shares the host out.
        assert_eq!(resolve_build_cpus(None, 8), BuildCpus::Shared { host: 8 });
        assert_eq!(
            resolve_build_cpus(Some(0), 8),
            BuildCpus::Shared { host: 8 }
        );
    }

    #[test]
    fn shared_cpus_divide_the_host_among_the_stages_running_at_once() {
        let host12 = BuildCpus::Shared { host: 12 };
        // Alone, or beside few: the cap. Beside more: its share, rounded up so the host
        // stays fully used (12 over 5 stages is 3 each, not 2).
        assert_eq!(host12.for_active(1), 4);
        assert_eq!(host12.for_active(3), 4);
        assert_eq!(host12.for_active(4), 3);
        assert_eq!(host12.for_active(5), 3);
        assert_eq!(host12.for_active(6), 2);
        // Never under the floor, however wide the build; `0` reads as alone.
        assert_eq!(host12.for_active(12), 2);
        assert_eq!(host12.for_active(40), 2);
        assert_eq!(host12.for_active(0), 4);
        // The cap bounds every share, however big the host.
        let host64 = BuildCpus::Shared { host: 64 };
        assert_eq!(host64.for_active(1), 4);
        assert_eq!(host64.for_active(8), 4);
        assert_eq!(host64.for_active(32), 2);
        // A host inside the cap gives what it has when alone.
        assert_eq!(BuildCpus::Shared { host: 3 }.for_active(1), 3);
        // A host under the floor gives what it has.
        assert_eq!(BuildCpus::Shared { host: 1 }.for_active(1), 1);
        assert_eq!(BuildCpus::Shared { host: 1 }.for_active(4), 1);
        assert_eq!(BuildCpus::Shared { host: 0 }.for_active(4), 1);
    }

    #[test]
    fn build_cpus_display_tells_a_shared_budget_from_a_fixed_count() {
        assert_eq!(BuildCpus::Fixed(8).to_string(), "8");
        assert_eq!(BuildCpus::Shared { host: 12 }.to_string(), "2..4 (shared)");
        assert_eq!(BuildCpus::Shared { host: 3 }.to_string(), "2..3 (shared)");
        // A host at or under the floor gives one number, not a degenerate `1..1`.
        assert_eq!(BuildCpus::Shared { host: 1 }.to_string(), "1 (shared)");
    }

    #[test]
    fn resolve_build_mem_defaults_to_4g_and_round_trips() {
        // Unset or blank yields the 4G default, which parses back to 4096 MiB.
        assert_eq!(resolve_build_mem(None), "4G");
        assert_eq!(resolve_build_mem(Some("   ")), "4G");
        assert_eq!(
            crate::run::parse_mem_mib(&resolve_build_mem(None)),
            Some(4096)
        );
        // A set value is trimmed and passed through verbatim.
        assert_eq!(resolve_build_mem(Some(" 8G ")), "8G");
        assert_eq!(resolve_build_mem(Some("2048")), "2048");
    }

    #[test]
    fn resolve_copy_dest_honours_workdir() {
        // Absolute dest: used verbatim, whatever the workdir.
        assert_eq!(resolve_copy_dest("/opt/app", "/w"), "/opt/app");
        // Relative dest: resolved against WORKDIR (the reported bug — `.` landed at /).
        assert_eq!(resolve_copy_dest(".", "/w"), "/w/");
        assert_eq!(resolve_copy_dest("./s.sh", "/w"), "/w/s.sh");
        assert_eq!(resolve_copy_dest("s.sh", "/w"), "/w/s.sh");
        // A trailing slash (directory target) is preserved.
        assert_eq!(resolve_copy_dest("sub/", "/w"), "/w/sub/");
        // WORKDIR = / (or a trailing slash on it) must not double the separator.
        assert_eq!(resolve_copy_dest("s.sh", "/"), "/s.sh");
        assert_eq!(resolve_copy_dest(".", "/"), "/");
        assert_eq!(resolve_copy_dest("s.sh", "/w/"), "/w/s.sh");
    }

    #[test]
    fn scratch_mount_target_enforces_the_from_scratch_contract() {
        let mount = |from: Option<&str>, target: Option<&str>| Mount {
            typ: "bind".into(),
            from: from.map(str::to_string),
            target: target.map(str::to_string),
            ..Mount::default()
        };

        // No mounts, or only stage/context binds → no scratch target, no error.
        assert_eq!(scratch_mount_target(&[]).unwrap(), None);
        let stage = mount(Some("builder"), Some("/in"));
        assert_eq!(scratch_mount_target(&[&stage]).unwrap(), None);

        // A single from=scratch mount returns its target.
        let scratch = mount(Some("scratch"), Some("/s"));
        assert_eq!(
            scratch_mount_target(&[&scratch]).unwrap(),
            Some("/s".into())
        );

        // from=scratch without a target is rejected.
        let no_target = mount(Some("scratch"), None);
        assert!(scratch_mount_target(&[&no_target]).is_err());

        // Two from=scratch mounts in one step are rejected (they share one device).
        let scratch2 = mount(Some("scratch"), Some("/s2"));
        assert!(scratch_mount_target(&[&scratch, &scratch2]).is_err());

        // rw on a non-scratch mount is rejected.
        let rw_stage = Mount {
            rw: true,
            ..mount(Some("builder"), Some("/in"))
        };
        assert!(scratch_mount_target(&[&rw_stage]).is_err());

        // uid/gid/mode on a non-scratch mount is rejected.
        for spec in [
            Mount {
                uid: Some("1000".into()),
                ..mount(Some("builder"), Some("/in"))
            },
            Mount {
                gid: Some("1000".into()),
                ..mount(None, Some("/in"))
            },
            Mount {
                mode: Some("0700".into()),
                ..mount(None, Some("/in"))
            },
        ] {
            assert!(scratch_mount_target(&[&spec]).is_err());
        }

        // A tmpfs mount is exempt from the read-only checks (writable by nature, only size=
        // honored) and is not a scratch target.
        let tmpfs = Mount {
            typ: "tmpfs".into(),
            target: Some("/cache".into()),
            size: Some("1g".into()),
            ..Mount::default()
        };
        assert_eq!(scratch_mount_target(&[&tmpfs]).unwrap(), None);
        // uid/gid/mode are not honored on tmpfs, so they are rejected rather than ignored.
        for spec in [
            Mount {
                uid: Some("1000".into()),
                ..tmpfs.clone()
            },
            Mount {
                mode: Some("0700".into()),
                ..tmpfs.clone()
            },
        ] {
            assert!(scratch_mount_target(&[&spec]).is_err());
        }
        // A tmpfs alongside a from=scratch mount still yields the scratch target.
        assert_eq!(
            scratch_mount_target(&[&tmpfs, &scratch]).unwrap(),
            Some("/s".into())
        );

        // The same options on the from=scratch mount are accepted.
        let scratch_opts = Mount {
            rw: true,
            uid: Some("1000".into()),
            gid: Some("1000".into()),
            mode: Some("0700".into()),
            ..mount(Some("scratch"), Some("/s"))
        };
        assert_eq!(
            scratch_mount_target(&[&scratch_opts]).unwrap(),
            Some("/s".into())
        );
    }

    fn source_labels(batch: &[(String, PathBuf)]) -> Vec<String> {
        batch.iter().map(|(label, _)| label.clone()).collect()
    }

    fn test_sources(n: usize) -> Vec<(String, PathBuf)> {
        (0..n)
            .map(|i| (format!("s{i}"), PathBuf::from(format!("/tmp/s{i}.ext4"))))
            .collect()
    }

    #[test]
    fn a_failed_heredoc_run_is_named_by_its_opener() {
        let msg = run_failure(1, "false <<'EOF'\nSENTINEL\nEOF", Some("false <<'EOF'"));
        assert_eq!(msg, "RUN exited 1: false <<'EOF'");
        assert_eq!(run_failure(2, "make", None), "RUN exited 2: make");
        // nor does --print-plan's transcript show the body
        let mut ex = DryRun::new();
        let base = ex.from_image("b", "debian").unwrap();
        ex.run(
            &base,
            &Cmdline::Shell("cat <<EOF\nSENTINEL\nEOF".into()),
            Some("cat <<EOF"),
            &[],
            &ShellState::default(),
        )
        .unwrap();
        assert!(!ex.transcript.iter().any(|l| l.contains("SENTINEL")));
        assert!(ex.transcript.iter().any(|l| l.ends_with("cat <<EOF")));
    }

    #[test]
    fn dryrun_records_primitives() {
        let mut ex = DryRun::new();
        let base = ex.from_image("build", "debian:bookworm").unwrap();
        assert_eq!(base.label, "build");
        ex.run(
            &base,
            &Cmdline::Shell("apt-get update".into()),
            None,
            &[],
            &ShellState {
                user: "root".into(),
                workdir: "/".into(),
                ..Default::default()
            },
        )
        .unwrap();
        ex.export_ext4(&base, Path::new("/tmp/out.ext4"), ImageFormat::Raw)
            .unwrap();
        assert_eq!(ex.transcript[0], "from-image build (debian:bookworm)");
        assert!(ex.transcript[1].contains("apt-get update"));
        assert!(ex.transcript[2].starts_with("export-ext4"));
    }

    #[test]
    fn source_batch_slides_forward_in_first_use_order() {
        let n = MAX_SOURCE_DISKS + 7;
        let sources = test_sources(n);

        let first = select_source_batch(&sources, &["s0"], "app", MAX_SOURCE_DISKS).unwrap();
        assert_eq!(
            source_labels(&first),
            (0..MAX_SOURCE_DISKS)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
        );

        let next_label = format!("s{MAX_SOURCE_DISKS}");
        let second =
            select_source_batch(&sources, &[next_label.as_str()], "app", MAX_SOURCE_DISKS).unwrap();
        assert_eq!(
            source_labels(&second),
            (MAX_SOURCE_DISKS..n)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn source_batch_keeps_scattered_needed_sources() {
        // Two needed sources farther apart than one forward window forces the scatter path.
        let n = MAX_SOURCE_DISKS + 8;
        let sources = test_sources(n);
        let far = format!("s{}", n - 1);
        let batch =
            select_source_batch(&sources, &["s0", far.as_str()], "app", MAX_SOURCE_DISKS).unwrap();
        let labels = source_labels(&batch);

        assert!(labels.iter().any(|label| label == "s0"));
        assert!(labels.contains(&far));
        assert!(labels.len() <= MAX_SOURCE_DISKS);
    }

    #[test]
    fn source_batch_with_no_needed_sources_takes_the_first_window() {
        // A context-only instruction needs no source stage; the batch still fills the boot
        // with the leading window so a later source-using instruction can likely reuse it.
        let sources = test_sources(MAX_SOURCE_DISKS + 8);
        let batch = select_source_batch(&sources, &[], "app", MAX_SOURCE_DISKS).unwrap();
        assert_eq!(
            source_labels(&batch),
            (0..MAX_SOURCE_DISKS)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn source_batch_rejects_single_instruction_over_budget() {
        let sources = test_sources(MAX_SOURCE_DISKS + 8);
        let needed: Vec<String> = (0..=MAX_SOURCE_DISKS).map(|i| format!("s{i}")).collect();
        let needed_refs: Vec<&str> = needed.iter().map(String::as_str).collect();
        let err = select_source_batch(&sources, &needed_refs, "app", MAX_SOURCE_DISKS).unwrap_err();

        assert!(
            err.to_string()
                .contains(&format!("at most {MAX_SOURCE_DISKS} sources"))
        );
    }

    #[test]
    fn host_copy_from_stage_resolves_absolute_sources_in_the_stage() {
        // `COPY --from=<stage> /t /t2`: the absolute source is a path *in the source
        // stage*, never a host path.
        let tmp = tmpdir("host-from");
        let mut h = Host::new(tmp.join("scratch"));
        let lib = h.from_scratch("lib").unwrap();
        std::fs::write(h.stage_dir(&lib).unwrap().join("t"), "tool").unwrap();
        let app = h.from_scratch("app").unwrap();
        let op = Copy {
            sources: vec!["/t".into()],
            dest: "/t2".into(),
            json: false,
            from: Some("lib".into()),
            chown: None,
            chmod: None,
            link: false,
            add: None,
            extra_flags: Vec::new(),
        };
        h.copy(&app, &op, Some(&lib), "/").unwrap();
        let copied = std::fs::read_to_string(h.stage_dir(&app).unwrap().join("t2")).unwrap();
        assert_eq!(copied, "tool");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn host_copy_requires_and_reads_the_stage_context() {
        // A context COPY reads the context `stage_sources` declared for the stage —
        // and errors if it runs before any stage declared one.
        let tmp = tmpdir("host-ctx");
        let stage = tmp.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("f.txt"), "from-stage").unwrap();

        let mut h = Host::new(tmp.join("scratch"));
        let fs = h.from_scratch("s").unwrap();
        let op = Copy {
            sources: vec!["f.txt".into()],
            dest: "/f.txt".into(),
            json: false,
            from: None,
            chown: None,
            chmod: None,
            link: false,
            add: None,
            extra_flags: Vec::new(),
        };
        assert!(h.copy(&fs, &op, None, "/").is_err());
        h.stage_sources(&[], &stage).unwrap();
        h.copy(&fs, &op, None, "/").unwrap();
        let copied = std::fs::read_to_string(h.stage_dir(&fs).unwrap().join("f.txt")).unwrap();
        assert_eq!(copied, "from-stage");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn named_context_source_is_read_by_copy_from() {
        // The case this exists for: a file that must stay outside the Dockerfile's own context is
        // reached through `--build-context <name>=<dir>` + `COPY --from=<name>`, with no
        // staging copy into the context.
        let tmp = tmpdir("namedctx");
        let ctx = tmp.join("ctx");
        let extra = tmp.join("shared");
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::write(ctx.join("own.txt"), b"from the stage's own context").unwrap();
        std::fs::write(extra.join("setup.sh"), b"#!/bin/sh\necho setup").unwrap();

        let mut h = Host::new(tmp.join("scratch"));
        let src = h.context_source("shared", &extra).unwrap();
        assert_eq!(
            src.label, "context/shared",
            "labelled distinctly from a stage"
        );
        h.stage_sources(std::slice::from_ref(&src), &ctx).unwrap();
        let fs = h.from_scratch("s").unwrap();

        let copy = |sources: Vec<String>, dest: &str, from: Option<&str>| Copy {
            sources,
            dest: dest.into(),
            json: false,
            from: from.map(str::to_string),
            chown: None,
            chmod: None,
            link: false,
            add: None,
            extra_flags: Vec::new(),
        };
        // A COPY from the named context reads that directory...
        h.copy(
            &fs,
            &copy(vec!["setup.sh".into()], "/setup.sh", Some("shared")),
            Some(&src),
            "/",
        )
        .unwrap();
        // ...while a plain COPY still reads the stage's own context.
        h.copy(
            &fs,
            &copy(vec!["own.txt".into()], "/own.txt", None),
            None,
            "/",
        )
        .unwrap();

        let dir = h.stage_dir(&fs).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("setup.sh")).unwrap(),
            "#!/bin/sh\necho setup"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("own.txt")).unwrap(),
            "from the stage's own context"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn host_builds_a_real_ext4_from_scratch_and_copy() {
        // exercises the actual "Dockerfile → ext4 with only virtkit" path: a scratch
        // stage + a COPY, exported via crate::ext4. No docker/buildkit/mke2fs/VM.
        let tmp = tmpdir("host");
        let ctx = tmp.join("ctx");
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("hello.txt"), b"hi from virtkit").unwrap();

        let mut h = Host::new(tmp.join("scratch"));
        h.stage_sources(&[], &ctx).unwrap();
        let fs = h.from_scratch("s").unwrap();
        let op = Copy {
            sources: vec!["hello.txt".into()],
            dest: "/hello.txt".into(),
            json: false,
            from: None,
            chown: None,
            chmod: None,
            link: false,
            add: None,
            extra_flags: Vec::new(),
        };
        h.copy(&fs, &op, None, "/").unwrap();
        let out = tmp.join("out.ext4");
        h.export_ext4(&fs, &out, ImageFormat::Raw).unwrap();

        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.len() > 4096, "ext4 image should be non-trivial");
        // ext4 superblock magic 0xEF53 (LE) at byte offset 0x438.
        assert_eq!(&bytes[0x438..0x43a], &[0x53, 0xEF], "ext4 superblock magic");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stamp_epoch_tree_zeroes_the_tree_without_following_a_symlink() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tmpdir("stamp-epoch");
        let sub = tmp.join("tree/sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("f"), "x").unwrap();
        // an absolute symlink out of the tree, as `copy_tree` recreates one from a context;
        // it targets a *directory* so a walk that followed it would stamp host files
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "keep").unwrap();
        std::os::unix::fs::symlink(&outside, tmp.join("tree/link")).unwrap();

        stamp_epoch_tree(&tmp.join("tree")).unwrap();

        for p in [
            tmp.join("tree"),
            sub.clone(),
            sub.join("f"),
            tmp.join("tree/link"),
        ] {
            let mtime = std::fs::symlink_metadata(&p).unwrap().mtime();
            assert_eq!(mtime, 0, "{} was not stamped", p.display());
        }
        // the link itself was stamped, never what it points at
        assert_ne!(std::fs::symlink_metadata(&outside).unwrap().mtime(), 0);
        assert_ne!(
            std::fs::symlink_metadata(outside.join("keep"))
                .unwrap()
                .mtime(),
            0
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Invalid placement requests a full snapshot without aborting the build, just as
    /// `--debug` and a missing parent do.
    #[test]
    fn snapshot_reads_falls_back_to_a_whole_snapshot() {
        use oci_client::manifest::OciDescriptor;
        let chunk = |offset: &str, length: &str| OciDescriptor {
            digest: "sha256:00".into(),
            annotations: Some(
                [
                    (
                        "vnd.wallix.microvm.chunk.offset".to_string(),
                        offset.to_string(),
                    ),
                    (
                        "vnd.wallix.microvm.chunk.length".to_string(),
                        length.to_string(),
                    ),
                ]
                .into(),
            ),
            ..Default::default()
        };
        let delta = [(4096, 4096)];
        let good = [chunk("0", "65536"), chunk("65536", "65536")];
        assert_eq!(
            snapshot_reads(false, &good, &delta, &[]),
            Some(vec![(0, 65536)])
        );
        assert_eq!(snapshot_reads(true, &good, &delta, &[]), None);
        assert_eq!(snapshot_reads(false, &[], &delta, &[]), None);
        for bad in [
            chunk("x", "65536"),
            chunk(&u64::MAX.to_string(), "2"),
            OciDescriptor::default(),
        ] {
            assert_eq!(snapshot_reads(false, &[bad], &delta, &[]), None);
        }
    }

    /// The reassembly-localizer contract: `content_diff` byte-compares all of `within`, leaves
    /// base-identical holes neither overlay wrote clean, and catches in-place rewrites.
    #[test]
    fn content_diff_full_compare_leaves_holes_clean() {
        fn have(tool: &str) -> bool {
            std::process::Command::new(tool)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = tmpdir("content-diff-full");
        let base = dir.join("base.raw");
        let prev = dir.join("prev.qcow2");
        let cur = dir.join("cur.qcow2");
        // 1 MiB base (sixteen 64 KiB clusters) of 0xAA — four 256 KiB comparison blocks.
        std::fs::write(&base, vec![0xAAu8; 1024 * 1024]).unwrap();
        let overlay = |img: &std::path::Path| {
            assert!(
                std::process::Command::new("qemu-img")
                    .args(["create", "-q", "-f", "qcow2", "-F", "raw", "-b"])
                    .arg(&base)
                    .arg(img)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let write = |img: &std::path::Path, spec: &str| {
            assert!(
                std::process::Command::new("qemu-io")
                    .args(["-c", spec])
                    .arg(img)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        // prev writes cluster 2 (in block 0); cur writes cluster 10 (in block 2). Each overlay
        // leaves the other's cluster — and every other cluster — resolving to the base, so the
        // only logical differences are those two clusters, one per non-adjacent 256 KiB block.
        overlay(&prev);
        write(&prev, "write -P 0xBB 131072 65536");
        overlay(&cur);
        write(&cur, "write -P 0xCC 655360 65536");

        let whole = [(0u64, 1024 * 1024u64)];
        // Full compare: only the two blocks that actually differ, at 256 KiB granularity.
        let full = content_diff(&prev, &cur, &whole, &ChunkDirs::default()).unwrap();
        assert_eq!(
            full,
            vec![(0, 262144), (524288, 262144)],
            "full compare flags only the blocks whose bytes differ; base-identical holes are clean"
        );
        // A cluster both overlays allocate with the same bytes is clean.
        write(&cur, "write -P 0xBB 131072 65536");
        assert_eq!(
            content_diff(&prev, &cur, &whole, &ChunkDirs::default()).unwrap(),
            vec![(524288, 262144)]
        );
        // An in-place rewrite is caught by the bytes alone.
        write(&cur, "write -P 0xEE 131072 65536");
        assert_eq!(
            content_diff(&prev, &cur, &whole, &ChunkDirs::default()).unwrap(),
            vec![(0, 262144), (524288, 262144)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
