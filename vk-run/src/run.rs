//! `vk run` — dev: boot a generic OCI image as a microVM directly,
//! no gitlab-runner. The rootfs comes from a `source::Source` (a registry pull or
//! `docker export`, chosen by `--source`); it is turned into a cpio initramfs (RAM) or a
//! native ext4 disk, with the static virtkit-agent injected as PID 1; and booted on
//! the pinned `vmlinux` with built-in boot drivers. No initrd is needed
//! for the disk path (virtio-blk + ext4 are built in). docker aside (only with
//! `--source docker`/`auto`), nothing else is needed.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use vk_core::addr::SocketAddr;

use crate::source::Source;
use crate::timing::{Phase, Timings};
use crate::vmm::Vmm;

/// What the primary's `init: image` hands PID 1 to, and what runs first: `--init-argv` and
/// `--prepare` over the --primary service's `x-virtkit.init_argv` and `prepare`, as `--init`
/// overrides its `init`. They have to reach the image's own init, so an effective axis that is
/// not `image` refuses them.
fn effective_handoff(
    args: &RunArgs,
    primary: Option<&crate::compose::Unit>,
    init: InitSource,
) -> Result<vk_core::runcfg::Handoff> {
    let mut handoff = primary.map(|u| u.handoff.clone()).unwrap_or_default();
    if !args.init_argv.is_empty() {
        handoff.init = args.init_argv.clone();
    }
    if !args.prepare.is_empty() {
        handoff.prepare = args.prepare.clone();
    }
    if init != InitSource::Image && !handoff.is_empty() {
        let what = if !args.init_argv.is_empty() {
            "--init-argv".to_string()
        } else if !args.prepare.is_empty() {
            "--prepare".to_string()
        } else {
            let key = crate::compose::handoff_key(&handoff, RootMode::Rw).unwrap_or_default();
            format!("the --primary service's {key}")
        };
        bail!("{what} needs `init: image`, but the guest boots `init: {init}`");
    }
    Ok(handoff)
}

/// `--login-env` overrides the primary service's `x-virtkit.login_env`.
/// If both are absent, the agent chooses the default based on PID 1.
fn effective_login_env(
    args: &RunArgs,
    primary: Option<&crate::compose::Unit>,
) -> Option<vk_core::runcfg::LoginEnv> {
    args.login_env
        .clone()
        .or_else(|| primary.and_then(|u| u.login_env.clone()))
}

/// All primary boot modes pass the session environment, user and login selection.
fn session_config(
    env: &[(String, String)],
    user: &str,
    login_env: &Option<vk_core::runcfg::LoginEnv>,
) -> vk_core::runcfg::RunConfig {
    vk_core::runcfg::RunConfig {
        env: env.to_vec(),
        user: user.to_string(),
        login_env: login_env.clone(),
        ..Default::default()
    }
}

/// How `/` is mounted for the primary's `init: image` handoff: `--root` over the --primary
/// service's `x-virtkit.root`. Read-only needs that image init to hand to.
fn effective_root(
    args: &RunArgs,
    primary: Option<&crate::compose::Unit>,
    init: InitSource,
) -> Result<RootMode> {
    let root = args
        .root
        .unwrap_or(primary.map_or(RootMode::Rw, |u| u.root));
    if init != InitSource::Image && root == RootMode::Ro {
        let what = if args.root.is_some() {
            "--root ro"
        } else {
            "the --primary service's x-virtkit `root: ro`"
        };
        bail!("{what} needs `init: image`, but the guest boots `init: {init}`");
    }
    Ok(root)
}

/// The primary's init axis, per the uniform-axes model: a non-`Default` `--init` overrides
/// every unit (a run-wide force), else the --primary service's own marker applies, else
/// `Default`. Non-compose boots (plain image / `-f`) have no marker, so they keep the flag.
fn primary_init(args: &RunArgs, primary: Option<&crate::compose::Unit>) -> InitSource {
    match (args.init, primary) {
        (InitSource::Default, Some(unit)) => unit.init,
        (init, _) => init,
    }
}

/// The host USB devices a guest takes over, by sysfs name: what `--usb`, `x-virtkit.usb` or
/// a bundle's `usb` name in `selectors` ([`crate::usb::resolve`]).
pub fn usb_devices(selectors: &[String]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for selector in selectors {
        let name = crate::usb::resolve(selector)?;
        if names.contains(&name) {
            bail!("--usb {selector}: USB device {name} is named twice");
        }
        names.push(name);
    }
    Ok(names)
}

/// Refuse the USB devices `usb` to a guest on vk's own kernel when the file `kernel` has no
/// modules ([`crate::kmods`]): it was built before that kernel had USB drivers, and would
/// take the devices from their host drivers for a guest that can never see them. Another
/// kernel brings its own drivers, built in or loaded by the guest.
pub fn check_usb_kernel(usb: &[String], kernel: &Path) -> Result<()> {
    if !usb.is_empty() && crate::kmods::image_span(kernel)?.is_none() {
        bail!(
            "--usb: vk's kernel {} has no USB drivers: use a vk that embeds a newer kernel, or \
             boot a kernel with USB support (--kernel image, --kernel <path>, a --boot-disk or \
             a UEFI bundle)",
            kernel.display()
        );
    }
    Ok(())
}

/// Use the primary service's kernel when the CLI selects `Default`. A bare `--kernel image`
/// also preserves an image kernel the service names (a file, another image, or both). Other
/// CLI selections override it.
fn effective_kernel(cli: &KernelSource, primary: Option<&KernelSource>) -> KernelSource {
    match (cli, primary) {
        (KernelSource::Default, Some(own)) => own.clone(),
        (cli, Some(own)) if *cli == KernelSource::IMAGE && own.is_image() => own.clone(),
        (cli, _) => cli.clone(),
    }
}

/// The primary's extra kernel arguments: the --primary service's `x-virtkit.kernel_args`, then
/// `--kernel-arg`, so a flag repeating a parameter wins where the kernel takes the last one.
fn primary_kernel_args(args: &RunArgs, primary: Option<&crate::compose::Unit>) -> Vec<String> {
    primary
        .into_iter()
        .flat_map(|unit| &unit.kernel_args)
        .chain(&args.kernel_args)
        .cloned()
        .collect()
}

/// The `vk run` flag that asked for `kernel`, for the messages refusing it.
fn kernel_flag(kernel: &KernelSource) -> &'static str {
    match kernel {
        KernelSource::Image(crate::fullvm::ImageKernelRef {
            from: Some(_),
            path: Some(_),
        }) => "--kernel-from/--kernel-path",
        KernelSource::Image(crate::fullvm::ImageKernelRef { from: Some(_), .. }) => "--kernel-from",
        KernelSource::Image(crate::fullvm::ImageKernelRef { path: Some(_), .. }) => "--kernel-path",
        KernelSource::Image(_) => "--kernel image",
        KernelSource::Default | KernelSource::Path(_) => "--kernel",
    }
}

/// Name the CLI flag or primary service setting that selected `eff`. Both must be dropped
/// when the service would still select the same kernel without the flag.
fn kernel_remedy(cli: &KernelSource, primary: Option<&KernelSource>, eff: &KernelSource) -> String {
    if *cli == KernelSource::Default {
        "or drop the service's x-virtkit.kernel".to_string()
    } else if primary == Some(eff) {
        format!(
            "or drop {} and the service's x-virtkit.kernel",
            kernel_flag(cli)
        )
    } else {
        format!("or drop {}", kernel_flag(cli))
    }
}

pub use crate::fullvm::{InitSource, KernelSource, RootMode};

const VSOCK_PORT: u32 = 4444;
/// vsock port the guest SSH-agent forwarder dials; the host splices it to `$SSH_AUTH_SOCK`.
pub const SSH_AGENT_VSOCK_PORT: u32 = 2223;
pub use crate::sshagent::MAX_CLIENTS as SSH_AGENT_MAX_CONNS;
pub use crate::sshconf::GUEST_SSH_AGENT_SOCK;
/// Guest vsock port the agent's ssh-serve listens on (`--ssh`); mirrors the
/// agent's `SSH_VSOCK_PORT`.
const SSH_VSOCK_PORT: u32 = 2222;
/// Base of the switch's per-NIC port range: interface i is served on `NET_VSOCK_PORT + i`,
/// backing its virtio-net device.
pub const NET_VSOCK_PORT: u32 = 1024;
/// Switch VM id for the primary guest. Siblings use higher ids, and all NICs of a guest share
/// one id so `switch::handle_frame` accepts its addresses on any of its interfaces.
const PRIMARY_VM: u32 = 0;
/// vsock port the guest's host-exec forwarder dials (`--host-exec`); the host side
/// is a `vk-agent serve` on the bridged per-port socket, so guest tooling can run
/// host commands through its allowlist wrapper. Sits next to the control port (1099).
pub const HOST_EXEC_PORT: u32 = 1100;
/// Where a VM with service exec (`VIRTKIT_SERVICE_EXEC`) has the `vk-agent` that reaches it:
/// the agent's own directory, on the guest's `/run` tmpfs.
const GUEST_AGENT_DIR: &str = "/run/vk/bin";
/// First vsock port of the `socket` volumes: the i-th one is bridged on `+ i`, each dialed by
/// the guest agent's forwarder for that guest path and spliced host-side to the host socket
/// by `spawn_socket_forward`. Sits above the NIC range (1024 + up to 8) and the control and
/// host-exec ports, and [`MAX_SOCKET_VOLUMES`] keeps it below ssh (2222).
pub const SOCKET_VOLUME_PORT_BASE: u32 = 1300;
/// The most `socket` volumes one guest may declare. A ceiling at all because the ports run
/// upward from [`SOCKET_VOLUME_PORT_BASE`] and would eventually reach the ssh (2222) and
/// exec (4444) ports; this high because nothing here has wanted a fraction of it, and a
/// compose file that asks for more should be told the limit rather than boot a guest whose
/// ssh channel is somebody's docker socket.
pub const MAX_SOCKET_VOLUMES: usize = 64;

/// The vsock port bridging the `n`-th `socket` volume of one guest, refusing a guest that
/// declared more than [`MAX_SOCKET_VOLUMES`]. `guest` names the volume in the error.
pub fn socket_volume_port(n: usize, guest: &str) -> Result<u32> {
    if n >= MAX_SOCKET_VOLUMES {
        bail!("socket volume {guest}: at most {MAX_SOCKET_VOLUMES} socket volumes per guest");
    }
    Ok(SOCKET_VOLUME_PORT_BASE + n as u32)
}
/// The run LAN: gateway .1, the run VM .2, services from the top down.
pub const RUN_SUBNET: &str = "192.168.127.0/24";
/// Default run VM hostname; compose primaries use their service's hostname.
const PRIMARY_HOSTNAME: &str = "vm";

pub use crate::guestexec::GUEST_AGENT;

/// Guest mountpoint of a `--workdir` host-dir share (the live tree the command runs in).
const WORKDIR_MOUNT: &str = "/work";

pub use crate::egress_report::{AUDIT_LOG, NET_BYTES};

/// Wait for pending guest uploads and traffic accounting before the switch exits.
/// Covers [`crate::switch::DRAIN_DEADLINE`] plus shutdown margin. With no active flows,
/// the switch exits immediately.
pub const SWITCH_STOP: Duration = Duration::from_secs(crate::switch::DRAIN_DEADLINE.as_secs() + 3);

/// Where a `run <image>` rootfs comes from.
#[derive(Clone, Copy, Debug, PartialEq, clap::ValueEnum)]
pub enum SourceMode {
    /// pull straight from a registry (no docker daemon)
    Oci,
    /// export from the local docker daemon (`docker export`)
    Docker,
    /// resolve over the registry, falling back to docker for an unpushed image
    ///
    /// Only a registry not-found falls back; auth and network errors surface instead.
    Auto,
}

/// Preserve the guest command's non-zero exit as a typed run error so `vk run` and
/// `vk dev task` can reproduce its status.
#[derive(Debug)]
pub struct GuestExit(pub vk_core::messages::CmdResult);

impl std::fmt::Display for GuestExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.0.code, self.0.signal) {
            (Some(code), _) => write!(f, "guest command exited {code}"),
            // A signalled command carries no exit code, so the signal is what is reported.
            (None, Some(signal)) => write!(f, "guest command was killed by signal {signal}"),
            (None, None) => write!(f, "guest command ended without a status"),
        }
    }
}

impl std::error::Error for GuestExit {}

/// The guest command's exit carried by `e`, when that is what failed the run.
pub fn guest_exit(e: &anyhow::Error) -> Option<vk_core::messages::CmdResult> {
    e.root_cause()
        .downcast_ref::<GuestExit>()
        .map(|g| g.0.clone())
}

/// A finished guest command as a `Result`: exit 0, or no status at all (a backgrounded
/// command), is success; a non-zero code or a terminating signal is a typed [`GuestExit`]
/// so a caller that stands for the command can reproduce its status, signal included.
fn guest_status(result: vk_core::messages::CmdResult) -> Result<()> {
    match (result.code, result.signal) {
        (Some(0), _) | (None, None) => Ok(()),
        _ => Err(GuestExit(result).into()),
    }
}

/// Return the command's exit code or 128 + the terminating signal number.
/// Reject a missing status so the build cannot cache a step whose outcome is unknown.
fn session_exit_code(r: &vk_core::messages::CmdResult) -> Result<i32> {
    match (r.code, r.signal) {
        (Some(code), _) => Ok(code),
        (None, Some(signal)) => Ok(128i32.saturating_add(signal.max(1))),
        (None, None) => bail!("the guest command ended without an exit status"),
    }
}

/// Refuse a boot disk the run itself writes over: a file of the run's state (`root.qcow2`
/// and its `.tmp` and `.json` a `-f` or `--primary` build exports, a sibling's `svc-*`, ...),
/// named directly or through a symlink, or a hard link to `root.qcow2`, its `.tmp` or `.json`.
/// The disk must exist, checked before any build.
fn check_boot_disk_target(disk: &Path, work: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let refuse = || {
        anyhow::anyhow!(
            "--boot-disk {}: the run writes its state there; keep the disk elsewhere",
            disk.display()
        )
    };
    let cdisk = std::fs::canonicalize(disk)
        .with_context(|| format!("--boot-disk {}: cannot access", disk.display()))?;
    let cwork =
        std::fs::canonicalize(work).with_context(|| format!("state dir {}", work.display()))?;
    if let Ok(rel) = cdisk.strip_prefix(&cwork)
        && rel
            .components()
            .next()
            .is_some_and(|c| is_host_state_entry(c.as_os_str()))
    {
        return Err(refuse());
    }
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let disk_id = id(&cdisk);
    for name in ["root.qcow2", "root.qcow2.tmp", "root.qcow2.json"] {
        if disk_id.is_some() && id(&cwork.join(name)) == disk_id {
            return Err(refuse());
        }
    }
    Ok(())
}

/// Minimum host boot timeout. The initrd timeout is 10 seconds shorter.
const MIN_INITRD_BOOT_TIMEOUT_SECS: u64 = 30;

/// Apply the `--kernel-arg` token rules ([`crate::fullvm::check_kernel_token`]) with two
/// exceptions, whose text is still checked ([`crate::fullvm::check_kernel_token_text`]).
/// vk appends `rw` for setup, overriding an earlier bare `ro` or `rw`. A run's primary
/// supplies no `ip=` or `nfsaddrs=` setting, and the disk's initrd may need one to reach
/// the network, for example to unlock its root over SSH.
fn check_boot_cmdline(extra: &str) -> Result<()> {
    if extra.split_whitespace().next().is_none() {
        bail!("--boot-cmdline is empty: it names the root the disk's initrd mounts");
    }
    let initrd_own =
        |t: &str| matches!(t, "ro" | "rw") || t.starts_with("ip=") || t.starts_with("nfsaddrs=");
    for t in extra.split_whitespace() {
        let checked = if initrd_own(t) {
            crate::fullvm::check_kernel_token_text(t)
        } else {
            crate::fullvm::check_kernel_token(t)
        };
        checked.context("--boot-cmdline")?;
    }
    Ok(())
}

/// Signal that interrupted service startup or a foreground Ctrl-C handled by the run.
/// Exit with 128 + the signal number ([`stop_code`]) so a `--detach` parent reports failure.
#[derive(Debug, PartialEq)]
pub struct Stopped(pub i32);

impl Stopped {
    fn exit_code(&self) -> i32 {
        128 + self.0
    }
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stopped by signal {}", self.0)
    }
}

impl std::error::Error for Stopped {}

/// The exit code of a run that `e` says was stopped by a signal while its services started.
pub fn stop_code(e: &anyhow::Error) -> Option<i32> {
    e.downcast_ref::<Stopped>().map(Stopped::exit_code)
}

/// [`run`] for a caller with nothing to do after a stop: exit as [`stop_code`] says, at once.
pub async fn run_or_exit_on_stop(args: &RunArgs, cfg: &crate::config::Config) -> Result<()> {
    let result = run(args, cfg).await;
    if let Some(code) = result.as_ref().err().and_then(stop_code) {
        exit_stopped(code);
    }
    result
}

/// Exit with a [`stop_code`]. Re-raise SIGINT on Ctrl-C because a shell loop can continue
/// after exit 130. The `--detach` child returns the code for its parent to read.
pub fn exit_stopped(code: i32) -> ! {
    crate::termclean::remove_left();
    if code == Stopped(libc::SIGINT).exit_code() && !crate::detach::is_child() {
        crate::exec::reraise(libc::SIGINT);
    }
    std::process::exit(code)
}

/// What a run's registry proxy lends its guest ([`RunArgs::registry_proxy`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryProxy {
    /// `--registry-proxy`: the upstream registry base URL (`scheme://host`), forwarded to
    /// with the `--username`/`--password` credential and the `--ca` trust.
    Upstream(String),
    /// The shared cache store ([`crate::sharedcache`]), its proxy confined to the shared
    /// caches these aliases name. `asked_as` names the flag or config key that asked for
    /// them, for diagnostics ([`lend_shared_caches`]).
    Areas {
        aliases: Vec<String>,
        asked_as: &'static str,
    },
}

impl RegistryProxy {
    /// How the user asked for it, for a refusal to name.
    pub fn asked_as(&self) -> &'static str {
        match self {
            RegistryProxy::Upstream(_) => "--registry-proxy",
            RegistryProxy::Areas { asked_as, .. } => asked_as,
        }
    }
}

pub struct RunArgs {
    /// Image to boot (a docker ref or an OCI reference). Ignored when `dockerfile` is set
    /// — the rootfs is then built from the Dockerfile target.
    pub image: String,
    /// Boot a Dockerfile target instead of an image: build (or cache-restore, via `cache`)
    /// the target into an ext4 and boot it — no explicit `--out` ext4. Several files merge
    /// into one stage namespace; empty = an image boot.
    pub dockerfiles: Vec<PathBuf>,
    /// Target stage to boot (AS name or index; default: the last stage), with `dockerfiles`.
    pub target: Option<String>,
    /// Build-context roots, zipped positionally with `dockerfiles` (default: each
    /// Dockerfile's own directory).
    pub contexts: Vec<PathBuf>,
    /// Named build contexts (`--build-context <name>=<dir>`): extra directories a
    /// `COPY --from=<name>` may read, outside the Dockerfile's own context.
    pub build_contexts: Vec<(String, PathBuf)>,
    /// Resolved instruction-cache settings for every Dockerfile and compose-service build
    /// this run launches. Each stage's ext4 is pushed/pulled by content key, so repeat builds
    /// restore instead of rebuilding. Keep the destination, transport, and credentials together
    /// so each build path receives all three.
    pub cache: crate::build::CacheOpts,
    /// The config's `[registry]`, whose base images every build of this run asks for with its
    /// credential ([`crate::build::Options::base_registry`]); `None`: anonymously.
    pub base_registry: Option<crate::config::Registry>,
    /// `--build-arg NAME=VALUE` overrides for the Dockerfile build.
    pub build_args: Vec<(String, String)>,
    /// host dir shared read-write into the guest (at WORKDIR_MOUNT); the command runs
    /// there, so its outputs land back on the host. `None` = no share.
    pub workdir: Option<PathBuf>,
    /// How the `--workdir` share is cached: `Auto` (the default) keeps host edits visible
    /// within seconds; `Ephemeral` treats the tree as the guest's alone for the run and
    /// skips every flush and fsync — for a scratch checkout, or a build whose outputs are
    /// read only after the VM exits.
    pub workdir_cache: crate::vmm::ShareCache,
    /// Which kernel the guest boots on: virtkit's pinned kernel (`Default`), the
    /// image's own kernel + modules (`Image`), or an explicit kernel file (`Path`).
    pub kernel: KernelSource,
    /// `--root-image`: a raw disk image to boot as the root instead of the image's ext4
    pub root_image: Option<PathBuf>,
    /// `--boot-disk`: a persistent GPT disk booted on the kernel in its own `/boot`
    pub boot_disk: Option<PathBuf>,
    /// `--boot-cmdline`: kernel arguments for a `--boot-disk` whose own initrd mounts the root
    pub boot_cmdline: Option<String>,
    /// `--kernel-arg`: extra primary guest kernel arguments, already split and checked by
    /// [`crate::fullvm::kernel_args`]. They follow a `--primary` service's own
    /// `x-virtkit.kernel_args`.
    pub kernel_args: Vec<String>,
    /// Keep `console=ttyS0` (don't rewrite to hvc0) for a BYO stock kernel whose
    /// virtio-console is modular (`vk run --console-serial`). See [`crate::vmm::VmSpec`].
    pub console_serial: bool,
    /// Expose the guest PMU to the primary VM (`vk run --pmu`, trusted guests
    /// only). See [`crate::vmm::VmSpec::pmu`].
    pub pmu: bool,
    /// Let the primary VM run microVMs of its own (`vk run --nested`), on top of any
    /// `x-virtkit.nested` a `--primary` service declares. Compose services choose per
    /// service through that marker; build stages never nest. There is no off-switch: a
    /// `--primary` service that declares nesting gets it whether or not the flag is
    /// passed. See [`effective_nested`] and [`crate::vmm::VmSpec::nested`].
    pub nested: bool,
    /// `--usb`: host USB devices the primary VM takes over, as the user named them
    /// ([`usb_devices`]), on top of a `--primary` service's `x-virtkit.usb`.
    pub usb: Vec<String>,
    /// `None` uses the vk-agent embedded in `vk` (or the on-disk default).
    pub agent: Option<PathBuf>,
    /// where the rootfs comes from for an image boot (registry pull / docker export / auto)
    pub source: SourceMode,
    pub ca: Option<PathBuf>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub insecure: bool,
    /// Primary VM sizing (`--cpus`/`--mem`). `None` = a `--primary` service's own
    /// `x-virtkit.cpus`/`.mem`, else [`crate::units::DEFAULT_CPUS`]/[`crate::units::DEFAULT_MEM`] —
    /// an explicit flag overrides the service's declaration, like `--init`/`--kernel`.
    pub cpus: Option<u32>,
    pub mem: Option<String>,
    /// Primary VM placement (`vk run --numa`), resolved against the host topology on the
    /// command line. The default, [`crate::numa::Numa::Auto`], follows the host's `[numa] mode`.
    /// Compose services and build stages always follow the host mode.
    pub numa: crate::numa::Numa,
    /// How many NICs the primary VM gets on the run LAN (`vk run --nics`). `None` = a
    /// `--primary` service's own `x-virtkit.nics`, else one — an explicit flag overrides
    /// the service's declaration, like `--cpus`/`--mem`. See [`effective_nics`].
    pub nics: Option<u32>,
    /// Per-service overrides (`--service-cpus NAME=N`, `--service-mem NAME=SIZE`, and
    /// `--service-nics NAME=N`) layered over each named compose service's `x-virtkit`
    /// declaration.
    pub service_cpus: Vec<(String, u32)>,
    pub service_mem: Vec<(String, String)>,
    pub service_nics: Vec<(String, u32)>,
    /// How the guests trim idle file cache (`--reclaim`): the primary's policy, and the
    /// default for every service without an `x-virtkit.reclaim` of its own. `None` trims as
    /// `auto` does, but sizes no bundle's balloon.
    pub reclaim: Option<vk_core::reclaim::Policy>,
    /// The DAX window virtio-fs shares get (`--dax`): the primary's policy, and the default
    /// for every service without an `x-virtkit.dax` of its own. `None` = the default window.
    pub dax: Option<crate::vmm::Dax>,
    pub boot_timeout_secs: u64,
    /// `--vm-name` template for the VMM process name, `{name}` expanding to the stage /
    /// image / service name (see [`crate::vmm::resolve_proc_name`]). Default `vk:{name}`.
    pub vm_name: String,
    /// boot the rootfs as a cpio initramfs held in RAM instead of the default
    /// native-ext4 disk (needs --mem of roughly three times the image size)
    pub ram: bool,
    /// Who runs as PID 1 in the guest: vk-agent (`Default`), the image's own
    /// init/systemd (`Image`), or the image's ENTRYPOINT+CMD (`Entrypoint`) — the
    /// latter two via the preinit handoff, and both requiring an ext4 (a `-f` build
    /// or a non-`--ram` image).
    pub init: InitSource,
    /// `--init-argv`: the init `init: image` execs, with its arguments; empty = the --primary
    /// service's `x-virtkit.init_argv`, else `/sbin/init`
    pub init_argv: Vec<String>,
    /// `--prepare`: what the agent runs to completion before `init: image` hands PID 1 over;
    /// empty = the --primary service's `x-virtkit.prepare`, else nothing
    pub prepare: Vec<String>,
    /// `--root`: how `/` is mounted when `init: image` hands PID 1 over; `None` = the --primary
    /// service's `x-virtkit.root`, else rw
    pub root: Option<RootMode>,
    /// `--login-env` overrides the primary service's `x-virtkit.login_env`, which defaults
    /// to the policy for its init.
    pub login_env: Option<vk_core::runcfg::LoginEnv>,
    /// `--image-command` runs the image's ENTRYPOINT and CMD in place of the boot
    /// probe when there's no trailing command, as in `docker run`. It requires at
    /// least one of the two and rejects init modes that give the image PID 1.
    pub image_command: bool,
    /// attach an interactive shell once the guest is up (needs a terminal)
    pub shell: bool,
    /// allocate a pty for the command and wire it to the local terminal, so it runs
    /// interactively (`docker run -t`; needs a terminal). Ignored under `--shell`.
    pub tty: bool,
    /// give the guest egress via a userspace `vk switch` (DHCP + DNS + proxy);
    /// forced on by `compose` (the services live on that switch's LAN)
    pub net: bool,
    /// `--tap`: eth0 on a host tap; with `net`, the switch ports follow it
    pub tap: Option<crate::net::TapNet>,
    /// `--audit-egress`: record every external domain the *booted guest* resolves and print
    /// a "domains contacted" summary (with per-domain counts) when the run ends. Requires
    /// `net` (the switch is the resolver); observes without restricting egress.
    pub audit_egress: bool,
    /// `--build-audit-egress`: audit the `-f`/`--compose` *build*'s `RUN` egress instead of
    /// (or as well as) the booted guest — the build-phase counterpart of `audit_egress`,
    /// mirroring `--net` vs `--build-net`. Unused for a plain image boot (no build).
    pub build_audit_egress: bool,
    /// Hold the booted guest's egress to this allowlist, where empty lists deny everything;
    /// `None` = unrestricted. `vk dev`'s `egress = "restricted"`, `vk run`'s `--allow-ip`,
    /// `--allow-name` and `--egress-restrict` (see [`egress_from_flags`]): the run's own
    /// switch enforces it, so it binds compose siblings too. Requires `net`, and fails closed
    /// without it: no switch means no egress at all.
    pub egress_allow: Option<crate::switch::EgressFile>,
    /// Where `egress_allow` is written for the switch to follow: edits to this file change a
    /// running guest's allowlist without a restart (`vk dev`'s host-side apply). `None` = the
    /// lists are passed once and fixed. Ignored without `egress_allow`.
    pub egress_file: Option<PathBuf>,
    /// opt-in credential-injecting registry proxy: `vk` runs a host-local proxy and the guest
    /// reaches it credential-free at `registry.vk` (needs `--net`). `None` = disabled.
    pub registry_proxy: Option<RegistryProxy>,
    /// compose file whose services boot as sibling unit VMs on the run switch,
    /// resolvable by alias, torn down with the run. Images materialize per run
    /// into the work dir; the instruction cache provides repeat-run warmth.
    pub compose: Option<PathBuf>,
    /// activated compose profiles (profiled services stay down unless activated
    /// or depended on)
    pub profiles: Vec<String>,
    /// A fleet snapshot (`vk snapshot --run-dir`): each Windows service with a bundle there
    /// starts from it.
    pub from_snapshot: Option<PathBuf>,
    /// boot this compose service as the PRIMARY run VM (`docker compose run`):
    /// its image is the rootfs, its merged config the command's env (and, with no
    /// trailing command, its entrypoint+cmd the command); only its depends_on
    /// closure boots as siblings. Requires `compose`; excludes image/`-f`.
    pub primary: Option<String>,
    /// Egress for the `--file` build's `RUN` guests (`--build-net`,
    /// `--build-allow-ip`, `--build-allow-name`). Unused for an image boot.
    pub build_net: crate::build::BuildNet,
    /// forward the host SSH agent into the guest (keys never enter the guest)
    pub ssh_agent: bool,
    /// expose only these ~/.ssh/config host aliases (filtered agent + injected config);
    /// implies SSH-agent forwarding
    pub ssh_hosts: Vec<String>,
    /// pre-resolved agent-filter allowlist (.pub paths): `None` forwards the whole agent,
    /// `Some(v)` filters to `v` (an empty `v` fails closed, offering no key). Set by the dev
    /// `[dev.ssh]` path; `--ssh-host` still builds its own inside `ssh_agent_setup`.
    pub ssh_allow_pub: Option<Vec<PathBuf>>,
    /// pre-resolved guest ~/.ssh/config text to inject; set by `[dev.ssh]`.
    pub ssh_guest_config: Option<String>,
    /// serve SSH into the guest (the agent's ssh-serve over vsock; no sshd in the
    /// image) and print the ready-to-paste ssh command; sessions run as `ssh_user`
    pub ssh: bool,
    /// public keys authorised for `ssh` (OpenSSH format); empty = the standard
    /// ~/.ssh/id_*.pub identities
    pub ssh_keys: Vec<String>,
    /// user `ssh` sessions log in as (root unless the image has better — a dev
    /// image's unprivileged user keeps shared-tree ownership coherent)
    pub ssh_user: String,
    /// write the managed SSH client setup (key, config, `bin/{ssh,scp,sftp}` shims) into
    /// the state dir and authorise its key; implies `ssh` and requires `state_dir`
    pub ssh_client: bool,
    /// the `Host` alias the `ssh_client` config declares
    pub ssh_alias: String,
    /// pin the run's scratch dir (sockets, console log) to a stable path instead
    /// of a fresh temp dir, so external tooling can attach to the running VM; the
    /// directory is reused across runs and kept (an empty one under vk's managed
    /// run dir may be removed when its provisional name is reclaimed)
    pub state_dir: Option<PathBuf>,
    /// keep compose `persist` backings and project volumes beside the compose file even with a
    /// `state_dir`: set for a compose up whose state dir and name vk chose, so that running
    /// the project again finds its data
    pub project_data: bool,
    /// the state directory lock and the name and recipe to publish at readiness
    pub remembered: Option<std::sync::Arc<crate::names::Remembered>>,
    /// `vk dev start` holds this `state_dir` lock across identity removal and restoration on a miss
    pub state_lock: Option<std::sync::Arc<StateDirLock>>,
    /// the run's workspace root, which a compose file reads as `${VK_WORKSPACE}`;
    /// None = the launch cwd
    pub workspace: Option<PathBuf>,
    /// extra host-dir bind mounts into the primary (beyond `workdir`), same
    /// semantics as a `--primary` primary's compose volumes
    pub volumes: Vec<crate::compose::Volume>,
    /// in-guest symlinks (`src:dest`) created after the mounts — the single-file
    /// share escape hatch (virtiofs shares directories only); dangling sources
    /// are skipped by the agent
    pub symlinks: Vec<(String, String)>,
    /// raw host disk images attached after any rootfs disk (so vdb, vdc, … — but vda
    /// first under `--ram`, which has no rootfs disk) with the read-only flag — `vk run
    /// --disk`. The guest reads/writes them directly, so it can partition and install
    /// into a disk image (see the runner host-image build).
    pub extra_disks: Vec<(PathBuf, bool)>,
    /// record what the guest does from boot, one sample of its /proc every this many
    /// seconds (`vk run --atop[=SECS]`) — the same recording a CI job's guest makes,
    /// landing in `<state dir>/atop/atop.log` for `vk atop` to read. `None` = off.
    pub atop: Option<u64>,
    /// extra environment for the guest (`--env`/`--env-file`, flags last so they
    /// win), appended to the image env and persisted in-guest for login shells
    pub env: Vec<(String, String)>,
    /// serve host commands to the guest: a host-side `vk-agent serve` on a bridged
    /// vsock port, surfaced in-guest at /run/vk/host.sock
    pub host_exec: bool,
    /// force every host-exec command through this program (`serve --exec-wrapper`),
    /// e.g. an allowlist dispatcher
    pub host_exec_wrapper: Option<PathBuf>,
    /// write the compose file's identity fingerprints here, from the text this run loads,
    /// once it holds the state dir (`vk dev`'s boot record; see `dev::identity`). Only a run
    /// with a primary writes it: a services-only compose run is no `vk dev` boot
    pub compose_snapshot: Option<PathBuf>,
    /// client env vars passed through to the wrapper (`serve --exec-wrapper-env` globs)
    pub host_exec_env: Vec<String>,
    /// give a compose run's primary no `vk-agent exec --service` into its services
    pub no_service_exec: bool,
    /// a `vk dev` primary's boot, whose state directory is this run's working directory: its
    /// service manager, which it gets even without compose services, also lists the
    /// environment's endpoints to the primary
    pub dev_endpoints: bool,
    /// a `-f`/`--primary`/compose build may restore stages from the instruction
    /// cache but must not execute anything; a cache miss aborts (exit 3 at the CLI)
    pub require_cached: bool,
    /// daemonize once the guest is ready (foreground build/boot, background after); see
    /// [`crate::detach`]. Set only via the CLI `--detach` fork path.
    pub detach: bool,
    /// After the detached run's startup command, keep the VM alive until its exec server
    /// has had no active command for this many seconds. `Some(0)` waits until an explicit
    /// stop instead. The guest enforces the non-zero timeout and powers itself off.
    pub inactivity_timeout_secs: Option<u64>,
    /// where a `--detach` run redirects its output after detaching (default: discard)
    pub detach_log: Option<PathBuf>,
    pub command: Vec<String>,
}

/// `--boot-timeout`'s default: how long a guest may take for its agent to answer.
pub const DEFAULT_BOOT_TIMEOUT_SECS: u64 = 120;

/// The values `vk run`'s own flags default to, so a caller that builds a run from something
/// other than a command line — `vk dev`, from a devcontainer config — states only what it
/// means and cannot drift from the CLI on the rest. Kept in step with the clap defaults by
/// `defaults_match_the_cli` in the tests.
impl Default for RunArgs {
    fn default() -> Self {
        Self {
            image: String::new(),
            dockerfiles: Vec::new(),
            target: None,
            contexts: Vec::new(),
            build_contexts: Vec::new(),
            cache: Default::default(),
            base_registry: None,
            build_args: Vec::new(),
            workdir: None,
            workdir_cache: crate::vmm::ShareCache::Auto,
            kernel: KernelSource::Default,
            root_image: None,
            boot_disk: None,
            boot_cmdline: None,
            kernel_args: Vec::new(),
            console_serial: false,
            pmu: false,
            nested: false,
            usb: Vec::new(),
            agent: None,
            source: SourceMode::Auto,
            ca: None,
            username: None,
            password: None,
            insecure: false,
            cpus: None,
            mem: None,
            numa: crate::numa::Numa::Auto,
            service_cpus: Vec::new(),
            nics: None,
            service_mem: Vec::new(),
            service_nics: Vec::new(),
            reclaim: None,
            dax: None,
            boot_timeout_secs: DEFAULT_BOOT_TIMEOUT_SECS,
            vm_name: "vk:{name}".to_string(),
            ram: false,
            init: InitSource::Default,
            init_argv: Vec::new(),
            prepare: Vec::new(),
            root: None,
            login_env: None,
            image_command: false,
            shell: false,
            tty: false,
            net: false,
            tap: None,
            audit_egress: false,
            build_audit_egress: false,
            egress_allow: None,
            egress_file: None,
            registry_proxy: None,
            compose: None,
            profiles: Vec::new(),
            primary: None,
            from_snapshot: None,
            build_net: crate::build::BuildNet::All,
            ssh_agent: false,
            ssh_hosts: Vec::new(),
            ssh_allow_pub: None,
            ssh_guest_config: None,
            ssh: false,
            ssh_keys: Vec::new(),
            ssh_user: "root".to_string(),
            ssh_client: false,
            ssh_alias: "vk-run".to_string(),
            state_dir: None,
            project_data: false,
            remembered: None,
            state_lock: None,
            workspace: None,
            volumes: Vec::new(),
            symlinks: Vec::new(),
            extra_disks: Vec::new(),
            atop: None,
            env: Vec::new(),
            host_exec: false,
            host_exec_wrapper: None,
            compose_snapshot: None,
            host_exec_env: Vec::new(),
            no_service_exec: false,
            dev_endpoints: false,
            require_cached: false,
            detach: false,
            inactivity_timeout_secs: None,
            detach_log: None,
            command: Vec::new(),
        }
    }
}

/// Map `vk run`'s `--allow-ip` / `--allow-name` / `--egress-restrict` to
/// [`RunArgs::egress_allow`]: no flags means unrestricted; otherwise empty lists deny all
/// egress, as with `vk dev`'s `egress = "restricted"`. `net` is whether the run has a
/// switch (`--net` or `--compose`) to enforce the list. Validate names as `vk dev` does
/// and CIDRs with the switch's parser before any pull or build.
pub fn egress_from_flags(
    ips: &[String],
    names: &[String],
    restrict: bool,
    net: bool,
) -> Result<Option<crate::switch::EgressFile>> {
    if ips.is_empty() && names.is_empty() && !restrict {
        return Ok(None);
    }
    ensure!(
        net,
        "--allow-ip, --allow-name and --egress-restrict hold the guest's egress at the switch, \
         so they require --net (or --compose)"
    );
    crate::switch::check_allowlist(ips, names, "--allow-ip", "--allow-name")?;
    Ok(Some(crate::switch::EgressFile {
        allow_ip: ips.to_vec(),
        allow_name: names.to_vec(),
    }))
}

/// Reject allowlists and egress auditing for tap guests, whose default route bypasses
/// the switch.
fn check_tap_bypass(args: &RunArgs) -> Result<()> {
    ensure!(
        args.egress_allow.is_none(),
        "an egress allowlist (--allow-ip, --allow-name, --egress-restrict, or vk dev's \
         egress = \"restricted\") is enforced by the switch; a tap guest bypasses it"
    );
    ensure!(
        !args.audit_egress,
        "--audit-egress observes the switch; a tap guest's egress bypasses it"
    );
    Ok(())
}

pub async fn run(args: &RunArgs, cfg: &crate::config::Config) -> Result<()> {
    // SAFETY: isatty has no failure mode beyond returning 0
    if (args.shell || args.tty) && unsafe { libc::isatty(0) != 1 || libc::isatty(1) != 1 } {
        let flag = if args.shell { "--shell" } else { "-t" };
        bail!("{flag} requires stdin and stdout to be a terminal");
    }
    // Every path below boots a VM (a compose-only run included) and pulls or builds first,
    // so a host without KVM is refused here rather than by the VMM aborting after the pull.
    crate::check::require_kvm()?;
    // The VMM process-name template for every VM this run boots (the primary, plus any
    // compose siblings and Dockerfile stage builds, which reach it via the process-global).
    crate::vmm::set_vm_name_template(args.vm_name.clone());
    let mut work = match &args.state_dir {
        Some(dir) => {
            let held = match (&args.remembered, &args.state_lock) {
                (Some(r), _) if r.dir() == crate::vms::canonical(dir) => Some(r.lock()?),
                (_, Some(lock)) => Some(lock.try_clone().context("holding the state dir lock")?),
                _ => None,
            };
            WorkDir::pinned(dir.clone(), held)?
        }
        None => launch_dir(&default_scratch_base()?)?,
    };
    // No primary (no image, no -f, no --primary) + a compose file = compose up:
    // services only, held until ctrl-c.
    let services_only =
        args.image.is_empty() && args.dockerfiles.is_empty() && args.primary.is_none();
    work.say_starting();
    // The byte channel is a sum over everything appended to it, and a work dir can outlive the
    // run that made it: `--state-dir` is created-or-reused and never removed, and a run killed
    // by a signal leaves its `launch-<pid>` behind for a recycled pid to find. Cleared here so
    // this run reports its own traffic rather than every earlier run's on top of it.
    let _ = std::fs::remove_file(work.path.join(NET_BYTES));
    let _alive = work.pinned.then(|| {
        let dir = work.path.clone();
        crate::task::AbortOnDrop(tokio::spawn(async move {
            let mut every = tokio::time::interval(ACTIVE_EVERY);
            loop {
                every.tick().await;
                mark_active(&dir);
            }
        }))
    });
    // A local bundle directory (`vm.json` + disks) boots a UEFI guest: no agent, no kernel.
    // Its run is registered with or without `--state-dir`, its sockets being in its directory
    // either way, so `vk list`, `vk stop` and the rest find it; a temporary directory has to
    // hold its lock here as a pinned one already does.
    if let Some(bundle) = crate::uefi::Bundle::detect(&args.image)? {
        if args.root_image.is_some() {
            bail!("--root-image boots a Linux root, not a UEFI bundle");
        }
        if args.boot_disk.is_some() {
            bail!("--boot-disk boots a Linux disk, not a UEFI bundle");
        }
        if args.kernel != KernelSource::Default {
            bail!(
                "{} boots a Linux kernel, not a UEFI bundle",
                kernel_flag(&args.kernel)
            );
        }
        if !args.kernel_args.is_empty() {
            bail!("--kernel-arg is for a Linux kernel, not a UEFI bundle");
        }
        if args.image_command {
            bail!("--image-command runs an image's ENTRYPOINT and CMD, not a UEFI bundle");
        }
        work.lock()?;
        return crate::uefi::run(args, cfg, &work.path, bundle).await;
    }
    // --usb is checked before anything is pulled or built.
    let usb = usb_devices(&args.usb)?;
    // Resolve the agent and kernel: an explicit flag wins, else the copy embedded
    // in `vk` (served from a memfd), else the on-disk default.
    // Held for the VM's lifetime: an embedded asset lives in a memfd whose
    // /proc/self/fd path is only valid while the fd is open.
    let agent = crate::embed::resolve(crate::embed::Asset::Agent, args.agent.as_deref())?;
    if !agent.is_embedded() && !agent.path.is_file() {
        bail!(
            "vk-agent not found at {} (pass --agent, or use a `vk` with it embedded)",
            agent.path.display()
        );
    }
    // Resolve the pinned/explicit kernel: `--kernel <path>` wins, else the embedded
    // pinned kernel. With `--kernel image` the boot kernel is extracted from the image
    // instead, so a pinned kernel need not exist — skip its is-file check.
    let kernel_path = match &args.kernel {
        KernelSource::Path(p) => Some(p.as_path()),
        KernelSource::Default | KernelSource::Image(_) => None,
    };
    let kernel = crate::embed::resolve(crate::embed::Asset::Kernel, kernel_path)?;
    // A boot disk brings its own kernel too, unless compose siblings boot beside it.
    if !args.kernel.is_image()
        && (args.boot_disk.is_none() || args.compose.is_some())
        && !kernel.is_embedded()
        && !kernel.path.is_file()
    {
        bail!(
            "kernel not found at {} (pass --kernel, or use a `vk` with it embedded)",
            kernel.path.display()
        );
    }
    // The host config (loaded once in cli_main) drives image resolution (registry/docker
    // proxy, local dir) and the shared image cache location. `vk run` is rootless and
    // usually has no config file, so defaults apply; its cache then lives under
    // $XDG_CACHE_HOME rather than the CI default /var/lib/virtkit (unwritable for a dev),
    // unless the config pins a state_dir.
    // As far as the flags decide the kernel: a --primary service can bring its own, which
    // is known once compose is read.
    if args.primary.is_none() && args.boot_disk.is_none() && args.kernel == KernelSource::Default {
        check_usb_kernel(&usb, &kernel.path)?;
    }
    let state_dir = cache_root(cfg)?;
    // Started once this run holds its work dir — its state dir, for a `vk dev` boot — so the
    // pass finds it in use rather than an environment to reclaim.
    crate::autogc::maybe_start(cfg, &state_dir);

    if services_only {
        if args.root_image.is_some() {
            bail!(
                "--root-image is the primary VM's root, and a services-only compose run boots none"
            );
        }
        if args.boot_disk.is_some() {
            bail!("--boot-disk boots the primary VM, and a services-only compose run boots none");
        }
        if args.atop.is_some() {
            bail!("--atop records the primary VM, and a services-only compose run boots none");
        }
        if args.image_command {
            bail!(
                "--image-command runs the primary VM's image, and a services-only compose run \
                 boots none"
            );
        }
        // A host `--kernel PATH` still boots the siblings; an image kernel is the primary's.
        if args.kernel.is_image() {
            bail!(
                "{} is the primary VM's kernel, and a services-only compose run boots none",
                kernel_flag(&args.kernel)
            );
        }
        if !args.kernel_args.is_empty() {
            bail!(
                "--kernel-arg is for the primary VM's kernel, and a services-only compose run \
                 boots none (give services x-virtkit.kernel_args)"
            );
        }
        compose_up(args, cfg, &state_dir, &work.path, &agent.path, &kernel.path).await
    } else {
        build_and_boot(args, cfg, &state_dir, &work.path, &agent.path, &kernel.path).await
    }
}

/// The data dir: `$XDG_DATA_HOME/virtkit`, else `~/.local/share/virtkit`. What `vk` must not
/// lose lives here — the VM registry, the runs ledger, the baked `local/<name>` bundles of a
/// run with no `state_dir` — apart from its caches ([`cache_root`]).
pub fn default_data_base() -> Result<PathBuf> {
    vk_registry::cachehome::data_base().context("neither XDG_DATA_HOME nor HOME is set")
}

/// The image caches' tiers, each a directory of the cache root.
const CACHE_TIERS: [&str; 3] = [vk_registry::cachehome::REGISTRY, "docker", "build"];

/// The caches a configuration names, which no lookup moves: the tiers of a configured
/// `state_dir`, and an in-process store `[build] cache_registry` names.
pub fn configured_caches(cfg: &crate::config::Config) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = match &cfg.state_dir {
        Some(dir) => CACHE_TIERS.iter().map(|t| dir.join(t)).collect(),
        None => Vec::new(),
    };
    if let Some(repo) = cfg.build.cache_registry.as_deref()
        && let Some(dir) = crate::config::Registry::local_root_of(repo)
    {
        kept.push(dir);
    }
    kept
}

/// The dir `vk run` and the builds keep the image caches under: a configured `state_dir`,
/// else the default ([`vk_registry::cachehome::resolve_base`]), migrating the caches an older
/// release left in the data dir.
pub fn cache_root(cfg: &crate::config::Config) -> Result<PathBuf> {
    match &cfg.state_dir {
        Some(dir) => Ok(dir.clone()),
        None => Ok(
            vk_registry::cachehome::resolve_base(&CACHE_TIERS, &configured_caches(cfg))?
                .into_path(),
        ),
    }
}

/// [`cache_root`], changing nothing: for `vk gc` and `vk paths`, which use the caches where
/// they are.
pub fn located_cache_root(cfg: &crate::config::Config) -> Result<PathBuf> {
    match &cfg.state_dir {
        Some(dir) => Ok(dir.clone()),
        None => Ok(located_default_cache_root(cfg)?.into_path()),
    }
}

/// The default image-cache root where it is now: `$XDG_CACHE_HOME/virtkit` (else
/// `~/.cache/virtkit`) once each tier is there, else the data dir.
pub fn located_default_cache_root(
    cfg: &crate::config::Config,
) -> Result<vk_registry::cachehome::Home> {
    vk_registry::cachehome::locate_base(&CACHE_TIERS, &configured_caches(cfg))
}

/// Resolve the host's default `windows` cache, migrating it from the data dir if possible.
pub fn windows_cache() -> Result<PathBuf> {
    Ok(vk_registry::cachehome::resolve("windows", &[])?.into_path())
}

/// Locate [`windows_cache`] for the node's sweep without moving it.
pub fn located_windows_cache() -> Result<PathBuf> {
    Ok(vk_registry::cachehome::locate("windows", &[])?.into_path())
}

/// This run's launch dir under `base`, `launch-<pid>`, holding its lock — what `vk gc` tells
/// it from one a run killed by a signal left behind. On a filesystem without `flock` the run
/// goes on unlocked, and `vk gc` judges the dir by its pid. Found held — a `vk gc` removing a
/// dead run's dir this recycled pid is named for — the run takes `launch-<pid>-<nonce>` instead.
fn launch_dir(base: &Path) -> Result<WorkDir> {
    let pid = std::process::id();
    let mut work = WorkDir::create(base.join(format!("launch-{pid}")))?;
    let Err(e) = work.lock() else {
        return Ok(work);
    };
    let unsupported = e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.raw_os_error(),
                Some(libc::ENOLCK | libc::EOPNOTSUPP | libc::ENOSYS)
            )
        })
    });
    if unsupported {
        eprintln!("virtkit: warning: cannot lock the launch dir: {e:#}");
        return Ok(work);
    }
    // Not this run's to remove: whoever holds it does.
    std::mem::forget(work);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut work = WorkDir::create(base.join(format!("launch-{pid}-{nonce}")))?;
    work.lock()?;
    Ok(work)
}

/// A pinned state dir's sign of life, `<state-dir>/.virtkit-active`: touched when a run takes
/// the dir, every [`ACTIVE_EVERY`] while it holds it, and when it lets it go, so its mtime
/// tells when the dir was last in use to within that period, however the run ended. Dot-named,
/// so a guest share never writes it (see [`is_host_state_entry`]).
pub const ACTIVE_STAMP: &str = ".virtkit-active";
const ACTIVE_EVERY: Duration = Duration::from_secs(600);

/// Date `dir`'s [`ACTIVE_STAMP`] to now. Best-effort: a stamp that cannot be written leaves the
/// dir looking idle since the last one, or never used, which `vk gc` keeps.
fn mark_active(dir: &Path) {
    let stamp = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(ACTIVE_STAMP));
    if let Ok(f) = stamp {
        let _ = f.set_modified(std::time::SystemTime::now());
    }
}

/// When the pinned state dir `dir` was last in use, by its [`ACTIVE_STAMP`]; `None` when a run
/// of this `vk` never held it.
pub fn last_active(dir: &Path) -> Option<std::time::SystemTime> {
    std::fs::symlink_metadata(dir.join(ACTIVE_STAMP))
        .ok()
        .filter(std::fs::Metadata::is_file)?
        .modified()
        .ok()
}

/// How long a dead run's `launch-<pid>` dir must have sat unchanged before `vk gc` removes it.
const DEAD_LAUNCH_GRACE: Duration = Duration::from_secs(3600);

/// What [`collect_dead_launch_dirs`] reclaimed and left.
#[derive(Debug, Default)]
pub struct DeadLaunches {
    pub dirs: u64,
    pub bytes: u64,
    /// What a removal left in place or failed on.
    pub left: Vec<String>,
}

/// Remove the `launch-<pid>` dirs under the scratch base that runs killed by a signal left
/// behind (any other end removes its own). A dir is dead when its pid is gone, nobody holds its
/// lock, nothing in it changed for [`DEAD_LAUNCH_GRACE`], and it is this user's: the pid alone
/// misjudges a run in another pid namespace or a recycled pid, and a run of a `vk` that took no
/// lock is told only by the other two. The lock is held through the removal, which goes through
/// descriptors (see [`vk_fs::remove_tree_in`]). With `dry_run`, what it would remove.
pub fn collect_dead_launch_dirs(dry_run: bool) -> DeadLaunches {
    match default_scratch_base() {
        Ok(base) => dead_launch_dirs_in(&base, DEAD_LAUNCH_GRACE, dry_run),
        Err(_) => DeadLaunches::default(),
    }
}

fn dead_launch_dirs_in(base: &Path, grace: Duration, dry_run: bool) -> DeadLaunches {
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::MetadataExt;

    let mut done = DeadLaunches::default();
    let Ok(top) = vk_fs::open_dir(base) else {
        return done;
    };
    let Ok(names) = vk_fs::dir_names(top.as_fd()) else {
        return done;
    };
    let now = std::time::SystemTime::now();
    for name in names {
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix("launch-"))
            // `launch-<pid>`, or `launch-<pid>-<nonce>` for a run that found the first held.
            .and_then(|p| p.split('-').next())
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        if crate::spawn::pid_alive(pid) {
            continue;
        }
        // Refuses a symlink and anything but a directory.
        let Ok(dir) = vk_fs::open_dir_in(top.as_fd(), &name) else {
            continue;
        };
        // Release the directory lock on drop, including after a dry run.
        let Ok(lock) =
            vk_fs::reopen_dir(dir.as_fd()).map(|fd| vk_fs::LockFile::new(std::fs::File::from(fd)))
        else {
            continue;
        };
        // SAFETY: the fd is owned by `lock`, open across the call; LOCK_NB never waits.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            continue;
        }
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let mine = lock
            .metadata()
            .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() });
        let quiet = crate::image::last_changed(&lock)
            .is_some_and(|t| now.duration_since(t).unwrap_or_default() >= grace);
        if !mine || !quiet {
            continue;
        }
        let at = base.join(&name);
        // A run below it holds it: it stays while one does, and is not counted.
        if dry_run && in_use_below(&at, dir.as_fd()) {
            continue;
        }
        if dry_run {
            done.dirs += 1;
            let held = crate::usage::allocated_bytes(&at).unwrap_or(0);
            done.bytes = done.bytes.saturating_add(held);
            continue;
        }
        let Ok(hold) = hold_dir_for_removal(&at, dir.as_fd(), None) else {
            continue;
        };
        let last = (hold.as_ref()).map(|h| (std::ffi::OsStr::new(HOLD_LOCK), h.as_fd()));
        match vk_fs::remove_tree_in_last(top.as_fd(), &name, dir.as_fd(), last) {
            Ok(removed) => {
                done.bytes = done.bytes.saturating_add(removed.bytes);
                if removed.skipped.is_empty() {
                    done.dirs += 1;
                } else {
                    let kept = removed.kept(base);
                    done.left.push(format!(
                        "{}: left in place: {}",
                        at.display(),
                        kept.join(", ")
                    ));
                }
            }
            Err(e) => done.left.push(format!("{}: {e:#}", at.display())),
        }
    }
    done
}

/// Default base for a run's launch scratch: `$XDG_CACHE_HOME/virtkit`, else
/// `~/.cache/virtkit`. Deliberately NOT `std::env::temp_dir()`: that is often a small
/// RAM-backed tmpfs (e.g. a 16 GiB `/tmp`), and a `-f` build writes its stage ext4s and the
/// assembled `root.ext4` here — a large build would exhaust the tmpfs (ENOSPC) while the
/// real disk sits idle. Launch scratch is regenerable and removed on drop. `--state-dir`
/// overrides the base. The short `launch-<pid>` leaf leaves more of the 108-byte AF_UNIX
/// `sun_path` field for the base and socket name.
/// Builds without an output also use this base to avoid filling tmpfs.
pub fn default_scratch_base() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("virtkit"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_CACHE_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".cache/virtkit"))
}

pub use vk_core::unixpath::SUN_PATH_MAX;

/// The longest socket name the VMM itself binds or dials in a state dir — the vsock socket of
/// the highest port a bridged or published port can take. The host-only control socket
/// (`vsock.sock_1099.host`) is longer, but only `vk` binds and dials it, through the
/// `/proc/self/fd` fallback of `vk_core::unixpath`.
const LONGEST_SOCKET_NAME: &str = "vsock.sock_65535";

/// State directory byte limit for binding sockets by name, reserving room for the
/// separator and longest socket name.
pub const STATE_DIR_MAX: usize = SUN_PATH_MAX - 1 - LONGEST_SOCKET_NAME.len();

/// A boot session's own directory under `base` (the temp dir): its guest's exec socket, its
/// console log and its overlay's dirty-tracking socket. The name, `virtkit-session-<pid>-<stem>`,
/// is predictable and `base` is shared with every local user, so it is created here, private
/// (0700), and never taken as found: a directory someone else planted there would hand them
/// the guest's exec channel, and a `console.log` symlink planted in it would point the VMM's
/// truncating write at a file of their choosing. When the name is taken — by a planter, or by
/// a session an earlier process with this pid left behind — a random suffix picks one no one
/// could have planted. `build::sweep_stale_sessions` reads the pid from either form.
///
/// The directory is removed when the returned guard drops, until [`SessionDir::keep`] hands it
/// to the [`VmSession`] that removes it from then on: a boot that fails leaves nothing behind.
fn private_session_dir(base: &Path, stem: &str) -> Result<SessionDir> {
    let pid = std::process::id();
    let mut name = format!("virtkit-session-{pid}-{stem}");
    for _ in 0..8 {
        let path = base.join(&name);
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(SessionDir(Some(path))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                name = format!(
                    "virtkit-session-{pid}-{stem}-{}",
                    crate::scratch::random_nonce().context("naming a boot session dir")?
                );
            }
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
    }
    bail!(
        "could not create a private session directory under {}",
        base.display()
    )
}

/// A session directory [`private_session_dir`] created, removed on drop unless kept.
struct SessionDir(Option<PathBuf>);

impl SessionDir {
    /// The path, no longer removed on drop: the caller owns the directory now.
    fn keep(mut self) -> PathBuf {
        self.0.take().expect("a SessionDir is kept at most once")
    }
}

impl std::ops::Deref for SessionDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0
            .as_deref()
            .expect("a SessionDir is not used after keep")
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// A launch's named scratch dir — sockets, logs, and a `-f` build's ext4 live here
/// (an image boot's media are unlinked scratch fds). Removed on drop, so error and
/// panic unwinds clean it up too; only a signal kill can leak it.
///
/// A `--state-dir` run pins it to a caller-chosen path instead: the directory is
/// reused (stale sockets from a previous run are unlinked up front) and NEVER
/// removed — the stable socket paths are the whole point (external tooling
/// attaches to `vsock-auto://<dir>/vsock.sock:<port>` while the VM runs), and the
/// caller may keep its own files (SSH keys, bind-mount sources) alongside. Under a dir
/// too long for those paths to fit `sun_path`, only `vk` itself (`vk connect`, `vk exec`)
/// reaches the sockets: a tool that dials them by name cannot.
struct WorkDir {
    path: PathBuf,
    pinned: bool,
    /// Advisory exclusive `flock` on the dir itself, held for the run's lifetime: a pinned
    /// dir's from the start, so a second `--state-dir` run on the same path fails fast
    /// instead of unlinking the live run's sockets; a temporary dir's once [`WorkDir::lock`]
    /// takes it. The registry tells a live run by it ([`crate::vms::alive`]).
    _lock: Option<StateDirLock>,
}

impl WorkDir {
    fn create(path: PathBuf) -> Result<WorkDir> {
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
        // Marked a state dir from the start, so a run below it holds it before [`WorkDir::lock`].
        let _ = vk_fs::open_dir(&path).and_then(|d| {
            use std::os::fd::AsFd;
            open_hold(d.as_fd(), true).map_err(Into::into)
        });
        Ok(WorkDir {
            path,
            pinned: false,
            _lock: None,
        })
    }

    /// Create-or-reuse a caller-pinned scratch dir (`--state-dir`), taking its lock unless
    /// `held` is it already (a remembered run's, taken before its name was claimed).
    fn pinned(path: PathBuf, held: Option<StateDirLock>) -> Result<WorkDir> {
        // Make the path absolute so the registered run and derived paths work from any cwd.
        let path =
            std::path::absolute(&path).with_context(|| format!("resolving {}", path.display()))?;
        match &held {
            // Never made again here: the lock is on the dir `main` named, and must still be.
            Some(lock) => same_dir(lock, &path)?,
            None => crate::statefile::create_dir_all(&path)?,
        }
        // 0700 on create AND reuse: the dir holds the VM's control sockets (the
        // exec channel is a root shell in the guest), and unlike the temp-dir
        // default this path is caller-chosen — often inside a repo tree — so
        // deny other users traversal regardless of umask or a pre-existing mode.
        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(crate::statefile::DIR_MODE),
        )
        .with_context(|| format!("restricting {} to its owner", path.display()))?;
        let lock = match held {
            Some(lock) => lock,
            None => lock_state_dir(&path)?,
        };
        remove_stale_sockets(&path)?;
        mark_active(&path);
        Ok(WorkDir {
            path,
            pinned: true,
            _lock: Some(lock),
        })
    }

    /// Record startup for pinned runs, which register once up.
    fn say_starting(&self) {
        if self.pinned {
            crate::vmstate::starting(&self.path);
        }
    }

    /// Hold the dir's lock, which a pinned dir already does, so its run can be registered.
    fn lock(&mut self) -> Result<()> {
        if self._lock.is_none() {
            self._lock = Some(lock_state_dir(&self.path)?);
        }
        Ok(())
    }
}

/// `<state-dir>/.virtkit-gc`: the pid of a `vk gc` holding the dir's lock while it removes
/// what it reclaims there, for a run starting on the dir to wait it out rather than fail.
pub const GC_HOLDER: &str = ".virtkit-gc";
/// How long [`lock_state_dir`] waits for a `vk gc` that holds the dir.
const GC_HOLD_WAIT: Duration = Duration::from_secs(10);

/// A `vk gc`'s [`GC_HOLDER`] note in a state dir it holds locked, removed when dropped — before
/// the lock is let go.
pub struct GcHolder(PathBuf);

impl GcHolder {
    /// Write the note into the open, locked state dir `dir`. Best-effort: without it a run
    /// starting meanwhile fails as on any other holder.
    pub fn mark(dir: &std::fs::File) -> Option<GcHolder> {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(GC_HOLDER);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .ok()?;
        f.write_all(std::process::id().to_string().as_bytes())
            .ok()?;
        // The real path: the descriptor's stops naming it once the dir is closed.
        let real = std::fs::read_link(path.parent()?).ok()?.join(GC_HOLDER);
        Some(GcHolder(real))
    }
}

impl Drop for GcHolder {
    fn drop(&mut self) {
        // Best-effort: a stale note names a pid that holds nothing, which is never waited on.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Whether the holder of `f`'s lock, a state dir at `dir`, is the `vk gc` its note names.
fn gc_holds(dir: &Path, f: &std::fs::File) -> bool {
    let named = std::fs::read_to_string(dir.join(GC_HOLDER))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok());
    named.is_some() && flock_holder_pid(f) == named
}

/// How long [`lock_state_dir`] keeps retrying a refused lock before calling the dir in use.
/// Anything that tells a live run from a stale state dir by taking this lock for an instant —
/// `vk list` and `vk stop` do, through [`crate::vms::alive`] — must not read as a live run to
/// a run starting on the dir at that moment. A live run holds the lock for its whole
/// lifetime, so it is still refused.
pub const STATE_DIR_LOCK_GRACE: Duration = Duration::from_millis(100);
/// How often [`lock_state_dir`] retries within [`STATE_DIR_LOCK_GRACE`].
const STATE_DIR_LOCK_RETRY: Duration = Duration::from_millis(5);

/// A run's hold on its state dir: the dir's own lock, and shared locks on the [`HOLD_LOCK`]s
/// of the state dirs that hold it (see [`holding_state_dirs`]). All last as long as this.
#[derive(Debug)]
pub struct StateDirLock {
    dir: std::fs::File,
    /// Innermost first, each with the state dir it is the lock of.
    holding: Vec<(PathBuf, std::fs::File)>,
}

impl std::ops::Deref for StateDirLock {
    type Target = std::fs::File;
    fn deref(&self) -> &std::fs::File {
        &self.dir
    }
}

impl From<std::fs::File> for StateDirLock {
    /// A lock on `dir` alone.
    fn from(dir: std::fs::File) -> StateDirLock {
        StateDirLock {
            dir,
            holding: Vec::new(),
        }
    }
}

impl StateDirLock {
    /// The innermost held [`HOLD_LOCK`], with its state dir: a removal of the run's dir
    /// converts it to exclusive ([`remove_state_dir`]).
    pub fn hold(&self) -> Option<(&Path, &std::fs::File)> {
        self.holding.first().map(|(p, f)| (p.as_path(), f))
    }

    /// Another handle on all its locks, which hold while either handle lives.
    pub fn try_clone(&self) -> std::io::Result<StateDirLock> {
        Ok(StateDirLock {
            dir: self.dir.try_clone()?,
            holding: (self.holding.iter())
                .map(|(p, f)| Ok((p.clone(), f.try_clone()?)))
                .collect::<std::io::Result<_>>()?,
        })
    }
}

/// `<state-dir>/.virtkit-hold.lock`, which marks a state dir ([`holding_state_dirs`]): every
/// run on that dir or below it holds it shared for as long as it runs, and a removal or reset
/// holds it exclusive for as long as it works. Not the dir's own lock, which only a run on the
/// dir itself takes, so that run and those below it run side by side. A removal unlinks it last
/// ([`vk_fs::remove_tree_in_last`]).
pub const HOLD_LOCK: &str = ".virtkit-hold.lock";

/// The state dirs whose [`HOLD_LOCK`]s a run on `dir` holds shared, innermost first; a
/// removal of `dir` holds the first exclusive ([`holding_state_dir`]). Every run and every
/// removal of a state dir resolves them here, by one rule:
///
/// - A state dir is marked by its `HOLD_LOCK`, which `vk` makes when it creates a launch dir
///   or a build's scratch, and when a run first locks a state dir no marked dir holds.
/// - Walking up from `dir`, itself included, the first marked dir holds it. The walk never
///   reaches `/` or `$HOME`, and outside the dev and run state bases it stops there.
/// - Inside one of those bases the walk goes on to the direct child of the base, the
///   environment's or run's own state dir, which holds `dir` too, marked or not; a run below
///   a build's scratch in an environment so keeps both from removal.
/// - With nothing marked, `dir` itself.
///
/// A run on a dir no marked dir held when it started, such as one an earlier `vk` started or
/// one below a `--state-dir` that this `vk` has not yet run on, holds only its own: removals
/// look for it once, through [`crate::vms::nested_in_use`].
pub fn holding_state_dirs(dir: &Path) -> Vec<PathBuf> {
    let bases = [crate::devstate::dev_state_base(), crate::names::run_base()];
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| crate::vms::canonical(Path::new(&h)));
    holding_state_dirs_in(
        dir,
        &bases.into_iter().flatten().collect::<Vec<_>>(),
        home.as_deref(),
    )
}

/// The state dir a removal of `dir` holds the [`HOLD_LOCK`] of: the first of
/// [`holding_state_dirs`].
pub fn holding_state_dir(dir: &Path) -> PathBuf {
    holding_state_dirs(dir).swap_remove(0)
}

/// [`holding_state_dirs`] among `bases`, below `home`.
fn holding_state_dirs_in(dir: &Path, bases: &[PathBuf], home: Option<&Path>) -> Vec<PathBuf> {
    let dir = crate::vms::canonical(dir);
    let base_child = bases.iter().find_map(|base| {
        let base = crate::vms::canonical(base);
        let top = dir.strip_prefix(&base).ok()?.components().next()?;
        Some(base.join(top))
    });
    let mut held = Vec::new();
    for d in dir.ancestors() {
        if base_child.as_deref() == Some(d) {
            held.push(d.to_path_buf());
            break;
        }
        if d.parent().is_none() || Some(d) == home {
            break;
        }
        if std::fs::symlink_metadata(d.join(HOLD_LOCK)).is_ok() {
            held.push(d.to_path_buf());
            if base_child.is_none() {
                break;
            }
        }
    }
    if held.is_empty() {
        held.push(dir);
    }
    held
}

/// What [`hold_for_removal`] refuses with: a run on the state dir or below it holds its
/// [`HOLD_LOCK`].
#[derive(Debug)]
pub struct InUseBelow(String);

impl std::fmt::Display for InUseBelow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InUseBelow {}

/// Open the [`HOLD_LOCK`] of the dir open as `top`, creating it if `create`, never following a
/// link.
pub(crate) fn open_hold(
    top: std::os::fd::BorrowedFd<'_>,
    create: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(HOLD_LOCK).expect("no NUL in the name");
    // SAFETY: the descriptor is live and the name NUL-terminated.
    let fd = unsafe {
        libc::openat(
            top.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | if create { libc::O_CREAT } else { 0 },
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this call owns.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Name the [`HOLD_LOCK`] that [`open_hold`] could not open for a run or removal.
/// For symlinks, directories and access or device errors, explain when to remove it.
fn hold_error(e: std::io::Error, top: &Path) -> anyhow::Error {
    let path = top.join(HOLD_LOCK);
    match e.raw_os_error() {
        Some(libc::ELOOP | libc::EACCES | libc::EPERM | libc::EISDIR | libc::ENXIO) => {
            anyhow::Error::new(e).context(format!(
                "opening {}: it is not a lock file this user can open; remove it once nothing \
                 runs on {}",
                path.display(),
                top.display()
            ))
        }
        _ => anyhow::Error::new(e).context(format!("opening {}", path.display())),
    }
}

/// Hold the [`HOLD_LOCK`] of `top`, the state dir open as `dir`, exclusive, for its removal or
/// reset: refused while a run on it or below it holds it. Unlocked as it drops.
pub fn hold_for_removal(dir: std::os::fd::BorrowedFd<'_>, top: &Path) -> Result<vk_fs::LockFile> {
    let f = open_hold(dir, true).map_err(|e| hold_error(e, top))?;
    lock_hold_exclusive(f, top)
}

/// Whether a run on the state dir `dir`, open as `opened`, or below it holds the lock its
/// removal would take ([`hold_dir_for_removal`]): what a dry run leaves out. Makes nothing.
pub fn in_use_below(dir: &Path, opened: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::os::fd::AsFd;
    let top = holding_state_dir(dir);
    let f = match top == crate::vms::canonical(dir) {
        true => open_hold(opened, false).ok(),
        false => vk_fs::open_dir(&top)
            .ok()
            .and_then(|d| open_hold(d.as_fd(), false).ok()),
    };
    f.is_some_and(|f| {
        lock_hold_exclusive(f, &top)
            .err()
            .is_some_and(|e| e.downcast_ref::<InUseBelow>().is_some())
    })
}

/// [`hold_for_removal`] for a dry run, which makes nothing: `None` when `top` has no
/// [`HOLD_LOCK`], which no run of this `vk` has held.
pub fn hold_if_made(
    dir: std::os::fd::BorrowedFd<'_>,
    top: &Path,
) -> Result<Option<vk_fs::LockFile>> {
    match open_hold(dir, false) {
        Ok(f) => lock_hold_exclusive(f, top).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(hold_error(e, top)),
    }
}

/// Lock `f`, the [`HOLD_LOCK`] of `top`, exclusive without waiting.
fn lock_hold_exclusive(f: std::fs::File, top: &Path) -> Result<vk_fs::LockFile> {
    use std::os::unix::io::AsRawFd;
    let f = vk_fs::LockFile::new(f);
    // SAFETY: the fd is owned by `f`, which the caller keeps alive; LOCK_NB does not block.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(err).with_context(|| format!("locking {}", top.join(HOLD_LOCK).display()));
        }
        let who = flock_holder(&f).map_or_else(String::new, |h| format!(" ({h})"));
        return Err(anyhow::Error::new(InUseBelow(format!(
            "{} is in use by a VM run on it or below it{who} — stop that first",
            top.display()
        ))));
    }
    Ok(f)
}

/// Hold the [`HOLD_LOCK`] of the state dir that holds `dir` ([`holding_state_dir`]) exclusive,
/// for its removal or reset: `opened` is `dir`, open. `held` is the caller's own open handle on
/// a state dir's [`HOLD_LOCK`], as `(that dir, handle)`, shared or not: when that dir is the
/// one, it is converted rather than refused and `None` is returned, the lock being the
/// caller's. Fails with
/// [`InUseBelow`] while a run on or below that state dir holds it.
pub fn hold_dir_for_removal(
    dir: &Path,
    opened: std::os::fd::BorrowedFd<'_>,
    held: Option<(&Path, &std::fs::File)>,
) -> Result<Option<vk_fs::LockFile>> {
    use std::os::fd::AsFd;
    let top = holding_state_dir(dir);
    if let Some((_, held)) = held.filter(|(p, _)| *p == top) {
        use std::os::unix::io::AsRawFd;
        // The run's own open file: converted, not refused by it. A refused conversion may drop
        // the shared lock (flock(2)), which the caller is giving up anyway.
        // SAFETY: the fd is owned by `held`, open across the call; LOCK_NB never waits.
        if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let who = flock_holder(held).map_or_else(String::new, |h| format!(" ({h})"));
            return Err(anyhow::Error::new(InUseBelow(format!(
                "{} is in use by a VM run on it or below it{who} — stop that first",
                top.display()
            ))));
        }
        return Ok(None);
    }
    match top == crate::vms::canonical(dir) {
        true => hold_for_removal(opened, &top).map(Some),
        false => hold_for_removal(vk_fs::open_dir(&top)?.as_fd(), &top).map(Some),
    }
}

/// Remove the state dir `dir` whole, through descriptors, holding the [`HOLD_LOCK`] of the
/// state dir that holds it exclusive until it is gone ([`hold_dir_for_removal`]); its
/// [`HOLD_LOCK`], if any, is unlinked last, and left with `dir` unless it is the file held.
/// `own` is the caller's own run's lock on `dir`,
/// whose shared hold is converted rather than refused. Fails with [`InUseBelow`], removing
/// nothing, while another
/// run on or below that state dir holds it.
pub fn remove_state_dir(dir: &Path, own: Option<&StateDirLock>) -> Result<vk_fs::RemoveTree> {
    remove_state_dir_held(dir, own.and_then(StateDirLock::hold))
}

/// [`remove_state_dir`] with the caller's own handle on a state dir's [`HOLD_LOCK`] (see
/// [`hold_dir_for_removal`]).
pub fn remove_state_dir_held(
    dir: &Path,
    held: Option<(&Path, &std::fs::File)>,
) -> Result<vk_fs::RemoveTree> {
    use std::os::fd::AsFd;
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        bail!("{} is not a directory to remove", dir.display());
    };
    let parent = vk_fs::open_dir(parent)?;
    let opened = vk_fs::open_dir_in(parent.as_fd(), name)?;
    let hold = hold_dir_for_removal(dir, opened.as_fd(), held)?;
    // The lock taken, or the caller's own when it was converted.
    let lock = hold.as_deref().or(held.map(|(_, f)| f));
    let last = lock.map(|f| (std::ffi::OsStr::new(HOLD_LOCK), f.as_fd()));
    vk_fs::remove_tree_in_last(parent.as_fd(), name, opened.as_fd(), last)
}

/// A shared lock on the [`HOLD_LOCK`] of `top`, the state dir that holds `dir`, for a run on
/// `dir`: refused while a removal or reset of `top` holds it, past `grace`, and when `top` or
/// its lock was removed meanwhile.
fn lock_hold(
    top: &Path,
    dir: &Path,
    grace: Duration,
    after_refusal: &mut impl FnMut(),
) -> Result<std::fs::File> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    let opened = std::fs::File::from(vk_fs::open_dir(top)?);
    let f = open_hold(opened.as_fd(), true).map_err(|e| hold_error(e, top))?;
    let mut deadline = Instant::now() + grace;
    let mut waited_for_gc = false;
    // SAFETY: the fd is owned by `f`, which the caller keeps alive; flock returns 0 or
    // -1/errno and does not block under LOCK_NB.
    while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(err).with_context(|| format!("locking {}", top.join(HOLD_LOCK).display()));
        }
        if Instant::now() < deadline {
            after_refusal();
            continue;
        }
        // A `vk gc` reclaiming its images holds it only for the renames: wait for it, once.
        if !waited_for_gc && gc_holds(top, &f) {
            waited_for_gc = true;
            deadline = Instant::now() + GC_HOLD_WAIT;
            continue;
        }
        let who = flock_holder(&f).map_or_else(String::new, |h| format!(" ({h})"));
        bail!(
            "state-dir {} is in {}, which is being removed or reset{who} — try again once that \
             is done",
            dir.display(),
            top.display()
        );
    }
    // A removal that held it meanwhile unlinked it last: the lock now guards nothing.
    same_dir(&opened, top)?;
    let held = f.metadata().context("reading a held lock")?;
    let now = std::fs::symlink_metadata(top.join(HOLD_LOCK)).ok();
    if !now.is_some_and(|m| (m.dev(), m.ino()) == (held.dev(), held.ino())) {
        bail!(
            "state-dir {} was removed or replaced while this run waited for it — run it again",
            top.display()
        );
    }
    Ok(f)
}

/// Exclusive `flock` on the state dir itself: a second run on the same `--state-dir` would
/// unlink the live run's sockets and fight over the binds, so refuse it up front, once the
/// lock has stayed held for [`STATE_DIR_LOCK_GRACE`]. Advisory and filesystem-local, like the
/// other locks in the tree. It first takes the [`HOLD_LOCK`]s of the state dirs holding `dir`
/// ([`holding_state_dirs`]) shared.
pub fn lock_state_dir(dir: &Path) -> Result<StateDirLock> {
    lock_state_dir_within(dir, holding_state_dirs(dir), STATE_DIR_LOCK_GRACE, || {
        std::thread::sleep(STATE_DIR_LOCK_RETRY)
    })
}

/// [`lock_state_dir`] with the state dirs holding `dir`, a supplied grace and action after
/// each refusal. Tests release the holder in that action, after a definite refusal.
fn lock_state_dir_within(
    dir: &Path,
    holding: Vec<PathBuf>,
    grace: Duration,
    mut after_refusal: impl FnMut(),
) -> Result<StateDirLock> {
    use std::os::unix::io::AsRawFd;
    let holding = (holding.into_iter())
        .map(|h| lock_hold(&h, dir, grace, &mut after_refusal).map(|f| (h, f)))
        .collect::<Result<Vec<_>>>()?;
    let f = std::fs::File::open(dir).with_context(|| format!("opening {}", dir.display()))?;
    let mut deadline = Instant::now() + grace;
    let mut waited_for_gc = false;
    // SAFETY: the fd is owned by `f`, which the caller keeps alive; flock
    // returns 0 or -1/errno and does not block under LOCK_NB.
    while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            if Instant::now() < deadline {
                after_refusal();
                continue;
            }
            // A `vk gc` holds the dir only to rename what it reclaims: wait for it, once.
            if !waited_for_gc && gc_holds(dir, &f) {
                waited_for_gc = true;
                deadline = Instant::now() + GC_HOLD_WAIT;
                continue;
            }
            // The owning run prints its progress to the terminal that started it, not
            // here, so its pid is the only handle this caller gets on it.
            let who = flock_holder(&f).map_or_else(String::new, |h| format!(" ({h})"));
            bail!(
                "state-dir {} is in use by a live run{who} — stop that run, or pass a different --state-dir",
                dir.display()
            );
        }
        return Err(err).with_context(|| format!("locking {}", dir.display()));
    }
    // Locked while waiting is a dir that may since have been removed (by `vk clean --stale`) and
    // made again: its lock says nothing about the dir now at the path.
    same_dir(&f, dir)?;
    Ok(StateDirLock { dir: f, holding })
}

/// Whether `locked`, a dir's open handle, is still the dir at `dir`: same device and inode.
pub fn same_dir(locked: &std::fs::File, dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let held = locked.metadata().context("reading a locked state dir")?;
    let now = std::fs::metadata(dir).ok();
    if now.is_some_and(|m| (m.dev(), m.ino()) == (held.dev(), held.ino())) {
        return Ok(());
    }
    bail!(
        "state-dir {} was removed or replaced while this run waited for it — run it again",
        dir.display()
    )
}

/// Best-effort identity of the process that took `f`'s `flock`, as `pid 1234, up 19m`.
/// Look up `<major>:<minor>:<inode>` (major/minor in hex) in `/proc/locks` to avoid
/// scanning every process's fds. Each FLOCK names the original process even after it
/// exits, so an inheriting child such as a `--detach` run won't appear there.
/// The VM registry would name it better, but a run records itself there only once its
/// VMM is up, and the run holding the lock may still be building — so procfs is
/// the only source that covers the case, and `vk stop` has no entry to act on either.
/// `None` when procfs names nobody: the holder can exit between the refused lock and
/// this lookup, and on btrfs a subvolume's `st_dev` is not the superblock device
/// `/proc/locks` prints, so the line never matches. It is also `None` when locks released
/// elsewhere shifted the holder out of view on every pass. A holder that exits and has its pid
/// recycled before the age lookup is reported with the newcomer's age.
///
/// Callers use `Some` to wait for an existing environment (`dev::lock_holder`) or join a
/// running editor reconciliation (`vk dev code`) instead of starting another. The text is
/// for display only. An unknown lock holder passes `vms::stop_entry`'s initial check.
/// `vms::held_run` still requires a matching start time or, if none was recorded, a
/// matching lock holder before signalling.
pub fn flock_holder(f: &std::fs::File) -> Option<String> {
    let pid = flock_holder_pid(f)?;
    Some(match crate::usage::proc_age(pid) {
        Some(age) => format!("pid {pid}, up {}", crate::vms::fmt_uptime(age.as_secs())),
        None => format!("pid {pid}"),
    })
}

/// The pid [`flock_holder`] names, under the same caveats: the process that took the lock.
pub fn flock_holder_pid(f: &std::fs::File) -> Option<i32> {
    taker_pid(&proc_locks_key(f)?)
}

/// Open the disk `path` and take an exclusive `flock` without waiting. Where the filesystem
/// cannot lock it, warn and return the file unlocked. On contention, return
/// the error from `busy`, which can pass the open file to [`flock_holder`].
pub fn lock_exclusive(
    path: &Path,
    busy: impl FnOnce(&std::fs::File) -> anyhow::Error,
) -> Result<std::fs::File> {
    let opening = || format!("opening {}", path.display());
    // NFS grants an exclusive flock only on a file open for writing.
    let (file, writable) = match std::fs::File::options().read(true).write(true).open(path) {
        Ok(file) => (file, true),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EACCES | libc::EPERM | libc::EROFS)
            ) =>
        {
            (std::fs::File::open(path).with_context(opening)?, false)
        }
        Err(e) => return Err(e).with_context(opening),
    };
    if on_smb(&file).with_context(|| format!("reading the filesystem of {}", path.display()))? {
        unlocked(path, &"on SMB, a lock would keep the guest itself off it");
        return Ok(file);
    }
    take_flock(file, writable, path, busy)
}

/// Lock `<path>.lock`, creating it if needed. A lock on the disk's own inode would leave
/// its replacement unprotected.
pub fn lock_beside(
    path: &Path,
    busy: impl FnOnce(&std::fs::File) -> anyhow::Error,
) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    if let Some(parent) = lock.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock)
        .with_context(|| format!("opening {}", lock.display()))?;
    take_flock(file, true, path, busy)
}

/// Take `file`'s `flock` on behalf of `disk`, for [`lock_exclusive`] and [`lock_beside`].
/// `writable`: `file` is open for writing.
fn take_flock(
    file: std::fs::File,
    writable: bool,
    disk: &Path,
    busy: impl FnOnce(&std::fs::File) -> anyhow::Error,
) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    // SAFETY: flock takes the descriptor `file` keeps open and an integer.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        match unlocked_by(e.raw_os_error(), writable) {
            Unlocked::Busy => return Err(busy(&file)),
            Unlocked::CannotLock => unlocked(disk, &e),
            Unlocked::Failed => {
                return Err(e).with_context(|| format!("locking {}", disk.display()));
            }
        }
    }
    Ok(file)
}

/// Warn that nothing keeps a second guest off the disk `path`.
fn unlocked(path: &Path, why: &dyn std::fmt::Display) {
    eprintln!(
        "virtkit: warning: cannot lock {} ({why}), nor tell whether another guest is using it",
        path.display()
    );
}

/// Reasons an exclusive `flock` can fail.
#[derive(Debug, PartialEq)]
enum Unlocked {
    /// Another process holds the lock.
    Busy,
    /// Locking is unavailable (e.g. NFS without a lock service) or NFS requires
    /// write access for an exclusive lock.
    CannotLock,
    Failed,
}

fn unlocked_by(errno: Option<i32>, writable: bool) -> Unlocked {
    match errno {
        // SMB reports a lock held by another as EACCES.
        Some(libc::EWOULDBLOCK | libc::EACCES) => Unlocked::Busy,
        Some(libc::ENOLCK | libc::EOPNOTSUPP | libc::ENOSYS) => Unlocked::CannotLock,
        Some(libc::EBADF) if !writable => Unlocked::CannotLock,
        _ => Unlocked::Failed,
    }
}

/// Since Linux 5.5, SMB enforces `flock` on the server (flock(2)). A lock would
/// block I/O through other descriptors, including the VMM's.
fn on_smb(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    // SAFETY: `statfs` is a plain C struct for which all-zero is a valid value.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `file` keeps the descriptor open and `fs` is exclusively borrowed.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)] // f_type's width differs between libcs
    Ok(is_smb(fs.f_type as u64))
}

/// Match the low 32 bits of the SMB filesystem magic, which can be sign-extended
/// in a wider `f_type`.
fn is_smb(f_type: u64) -> bool {
    const CIFS_SUPER_MAGIC: u32 = 0xFF53_4D42;
    const SMB2_SUPER_MAGIC: u32 = 0xFE53_4D42;
    matches!(f_type as u32, CIFS_SUPER_MAGIC | SMB2_SUPER_MAGIC)
}

/// [`flock_holder_pid`] for the `/proc/locks` key `want`.
fn taker_pid(want: &str) -> Option<i32> {
    // A lock released between reads can shift a live holder out of the listing.
    // Retry before concluding that nobody holds the lock.
    (0..PROC_LOCKS_PASSES).find_map(|_| holder_pid(&proc_locks()?, want))
}

/// `/proc/locks` key for `f`: `<major>:<minor>:<inode>`, major/minor in hex.
fn proc_locks_key(f: &std::fs::File) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    let md = f.metadata().ok()?;
    Some(format!(
        "{:02x}:{:02x}:{}",
        libc::major(md.dev()),
        libc::minor(md.dev()),
        md.ino()
    ))
}

/// Maximum passes over `/proc/locks` before [`flock_holder`] reports no holder. Each pass
/// walks the whole list; missing a live holder requires a release ahead of it on every pass.
const PROC_LOCKS_PASSES: usize = 3;

/// The text of `/proc/locks`, read to its end. It is a `seq_file`, whose `read(2)` can stop
/// at a page however large the buffer, so a short read is not the end of the list.
fn proc_locks() -> Option<String> {
    use std::io::Read;

    let mut text = String::new();
    std::fs::File::open("/proc/locks")
        .ok()?
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The pid holding an `FLOCK` on `want` (`<major>:<minor>:<inode>`), out of the text of
/// `/proc/locks`. The first match is the holder: the kernel prints a lock ahead of any
/// request blocked on it, and a blocked line carries `->` where this shape wants `FLOCK`,
/// so a waiter can never be mistaken for the owner. `vk` only ever takes this lock
/// `LOCK_EX`, so the one it contends with is the only one there is to name; a foreign
/// shared `flock` on the same dir would leave the choice to line order.
fn holder_pid(locks: &str, want: &str) -> Option<i32> {
    locks.lines().find_map(|line| {
        // `108: FLOCK  ADVISORY  WRITE 1909494 fc:01:22151305 0 EOF`
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            // A lock held over NFS reports a negative pid, and one whose owner is outside
            // this pid namespace reports 0; neither names a process to point the caller at.
            [_, "FLOCK", _, _, pid, ino, ..] if *ino == want => {
                pid.parse().ok().filter(|p: &i32| *p > 0)
            }
            _ => None,
        }
    })
}

/// Whether `pid` holds `f`'s `flock`. Return `None` if procfs names no holder (see
/// [`flock_holder`]).
///
/// A flock belongs to the open file description. With `--detach`, the foreground process
/// takes the lock before `fork` and exits once the VM is up. The child keeps the lock
/// through the inherited descriptor, so check its fds when `/proc/locks` names another pid.
pub fn flock_held_by(f: &std::fs::File, pid: i32) -> Option<bool> {
    let want = proc_locks_key(f)?;
    let taker = taker_pid(&want)?;
    Some(taker == pid || holds_through_fd(pid, &want))
}

/// Check the descriptors of `pid` for an `FLOCK` on `want` (`<major>:<minor>:<inode>`).
/// Each `/proc/<pid>/fdinfo/<fd>` lists locks on the open file description under `lock:`
/// in `/proc/locks` format. Unreadable entries count as misses.
fn holds_through_fd(pid: i32, want: &str) -> bool {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
        return false;
    };
    fds.flatten()
        .any(|fd| std::fs::read_to_string(fd.path()).is_ok_and(|info| fdinfo_holds(&info, want)))
}

/// Whether the text of a `/proc/<pid>/fdinfo/<fd>` lists an `FLOCK` held on `want`.
fn fdinfo_holds(info: &str, want: &str) -> bool {
    info.lines().any(|line| {
        // `lock:	1: FLOCK  ADVISORY  WRITE 1909494 fc:01:22151305 0 EOF`
        let fields: Vec<&str> = line.split_whitespace().collect();
        matches!(fields.as_slice(), ["lock:", _, "FLOCK", _, _, _, ino, ..] if *ino == want)
    })
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.pinned {
            mark_active(&self.path);
            // At rest again, whether it ran, was stopped or never came up.
            crate::vmstate::clear_own(&self.path);
        } else if let Err(e) = remove_state_dir(&self.path, self._lock.as_ref())
            && e.downcast_ref::<InUseBelow>().is_some()
        {
            eprintln!("vk: keeping {}: {e:#}", self.path.display());
        }
    }
}

/// Unlink a previous run's socket files (`vsock.sock`, `vsock.sock_<port>`, …) from a
/// reused `--state-dir`, one level deep (the per-service `svc-*` dirs hold their own). A
/// stale unix socket file makes the next bind fail, so this must run before anything
/// listens; everything else in the directory is left alone — it may be the caller's. Safe
/// here specifically because the whole run — the switch included — is what's restarting; a
/// single sibling's own reboot (`units::boot_unit`) must NOT reuse this on its own `svc-*`
/// dir, since the switch there is a long-lived peer, not something this call is also about
/// to restart (see `boot_unit`'s own, narrower cleanup).
fn remove_stale_sockets(dir: &Path) -> Result<()> {
    let mut walk = vec![dir.to_path_buf()];
    while let Some(d) = walk.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() && d == *dir && name.starts_with("svc-") {
                walk.push(path);
            } else if ft.is_socket() {
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing stale {}", path.display()))?;
            }
        }
    }
    Ok(())
}

/// The registry credential `--username/--password/--ca/--insecure` name. Both the pull and
/// the `--registry-proxy` that lends it to the guest authenticate with it, so `--ca` is
/// turned into PEM in one place and an unreadable bundle fails naming the path rather than
/// as an opaque TLS error later.
fn cli_creds(args: &RunArgs) -> Result<crate::oci::Creds> {
    crate::oci::Creds {
        username: args.username.clone(),
        password: args.password.clone(),
        token: None,
        ca_pem: None,
        insecure: args.insecure,
    }
    .with_ca_file(args.ca.as_deref())
}

/// Pick the rootfs source for an image boot per `--source`. `auto` prefers the registry
/// (daemonless) and falls back to `docker export` only when the image is not in a registry
/// (a not-found resolve); auth/network errors propagate rather than silently using docker.
async fn resolve_source(args: &RunArgs) -> Result<Source> {
    let creds = cli_creds(args)?;
    let use_oci = match args.source {
        SourceMode::Oci => true,
        SourceMode::Docker => false,
        SourceMode::Auto => {
            let exists = crate::oci::manifest_exists(&args.image, &creds)
                .await
                .with_context(|| format!("checking the registry for {}", args.image))?;
            if !exists {
                crate::quiet::note!(
                    "virtkit: {} is not in a registry — falling back to docker",
                    args.image
                );
            }
            exists
        }
    };
    if use_oci {
        Ok(Source::Oci {
            reference: args.image.clone(),
            creds,
        })
    } else {
        Ok(Source::Docker {
            docker: "docker".into(),
            image: args.image.clone(),
        })
    }
}

/// Whether the VM booted as the primary nests: the caller's own request — `vk run --nested`,
/// or the runner's `[executor.vm] nested` on the CI executor — or the primary service's own
/// `x-virtkit.nested`. Nesting is a capability, not a setting with a default to override, so
/// the two are ORed rather than ranked the way the sizing and init/kernel axes are, which
/// also means a primary service declaring it nests with or without the request. Shared with
/// the executor (`crate::vm`) so one rule decides it on both paths.
pub fn effective_nested(requested: bool, primary_marker: bool) -> bool {
    requested || primary_marker
}

/// How many NICs the VM booted as the primary gets: `vk run --nics`, else the
/// `x-virtkit.nics` of the unit booting as the primary, else one. Ranked like the sizing
/// axes — an explicit flag overrides the service's declaration — rather than ORed like
/// nesting, because a NIC count is a setting with a default and not a capability.
fn effective_nics(
    requested: Option<u32>,
    compose_units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
) -> u32 {
    requested
        .or_else(|| {
            primary_idx
                .and_then(|i| compose_units.get(i))
                .map(|u| u.nics)
        })
        .unwrap_or(1)
}

/// The `x-virtkit.nested` of the unit booting as the primary, or `false` when no unit is
/// (`vk run --compose` with no `--primary`: compose up boots services only). A nesting
/// service that is not the primary is none of this function's business — it boots as a
/// sibling through [`crate::units::boot_unit`] with its own marker.
fn primary_nested_marker(
    compose_units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
) -> bool {
    primary_idx.is_some_and(|i| compose_units[i].nested)
}

/// The directory a run's VM-registry entry is filed under: its work dir, canonicalized so a
/// run given a relative `--state-dir` and a reader arriving by another path agree on the key.
/// Both the entry itself and the service-image correction the manager makes to it go through
/// here, so the two cannot disagree about which file they mean.
pub fn registry_key(work: &Path) -> PathBuf {
    crate::vms::canonical(work)
}

/// As a remembered run's VM is first ready, commit its name and record its recipe.
/// Best-effort like the registry entry: the VM is up whether or not they are recorded.
pub fn publish_remembered(args: &RunArgs) {
    if let Some(Err(e)) = args.remembered.as_ref().map(|r| r.publish()) {
        eprintln!("virtkit: warning: could not record the VM's name and run.json: {e:#}");
    }
}

/// Canonical project directory used by `vk list` and directory selectors: `--workspace`,
/// then `--workdir`, then the launch directory. `None` only when the cwd is unavailable.
pub fn project_dir(args: &RunArgs) -> Option<PathBuf> {
    args.workspace
        .as_deref()
        .or(args.workdir.as_deref())
        .map(crate::vms::canonical)
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .as_deref()
                .map(crate::vms::canonical)
        })
}

/// The VM's NAME in `vk list`: its compose primary, built Dockerfile with an optional target
/// stage, or image ref.
///
/// A Dockerfile takes precedence over an image ref because it supplies the rootfs and the image
/// is ignored. This follows [`unit_name`]'s source precedence, so the VMM and registry choose the
/// same boot source.
fn registry_label(
    primary: Option<&str>,
    image: &str,
    dockerfiles: &[PathBuf],
    target: Option<&str>,
) -> String {
    if let Some(primary) = primary {
        return primary.to_string();
    }
    // Multiple files share one stage namespace in input order. `--target` may name a stage in
    // any file, while the default is the last file's last stage; see `Plan::resolve_target`.
    // Name the last file and append the number of additional inputs.
    if let Some(built) = dockerfiles.last() {
        let mut label = dockerfile_label(built);
        if let Some(target) = target {
            label.push(':');
            label.push_str(target);
        }
        if dockerfiles.len() > 1 {
            label.push_str(&format!(" +{}", dockerfiles.len() - 1));
        }
        return label;
    }
    if !image.is_empty() {
        return image.to_string();
    }
    "vm".to_string()
}

/// Prefix the compose file with its directory (`shop/compose.yaml`) to distinguish projects.
fn compose_label(compose: &Path) -> String {
    let file = compose
        .file_name()
        .map_or_else(|| "compose".into(), |n| n.to_string_lossy().into_owned());
    let parent = match compose.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match crate::vms::canonical(parent).file_name() {
        Some(dir) => format!("{}/{file}", dir.to_string_lossy()),
        None => file,
    }
}

/// Use the file name in a Dockerfile label. For a generic `Dockerfile` or `Containerfile`, prefix
/// its directory to distinguish `.devcontainer/Dockerfile` from the repository's without using
/// a full path.
///
/// Resolve the directory first so equivalent path spellings produce the same label; a bare
/// `-f Dockerfile` has no parent until then. Conversion is lossy only at the final step because
/// the registry stores a `String` and never interprets the label as a path.
fn dockerfile_label(path: &Path) -> String {
    let file = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    let generic = ["dockerfile", "containerfile"]
        .iter()
        .any(|g| file.eq_ignore_ascii_case(g));
    if !generic {
        return file.into_owned();
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match crate::vms::canonical(parent).file_name() {
        Some(dir) => format!("{}/{file}", dir.to_string_lossy()),
        None => file.into_owned(),
    }
}

async fn build_and_boot(
    args: &RunArgs,
    cfg: &crate::config::Config,
    state_dir: &Path,
    work: &Path,
    agent: &Path,
    kernel: &Path,
) -> Result<()> {
    // Probe once on the host so incompatible kernels can be rejected before building.
    let root_fstype = match &args.root_image {
        Some(root) => Some(crate::fullvm::root_image_fstype(root)?),
        None => None,
    };
    if let Some(disk) = &args.boot_disk {
        // The disk's /boot names the kernel: an explicit one would be set aside.
        if args.kernel != KernelSource::Default {
            bail!(
                "--boot-disk {} boots the kernel in its /boot: drop {}",
                disk.display(),
                kernel_flag(&args.kernel)
            );
        }
        check_boot_disk_target(disk, work)?;
    }
    // Both non-default axes boot the image from an ext4 (the modular image kernel
    // mounts /dev/vda; the image's init pivots into it), so they need an ext4 — a `-f`
    // build or a non-`--ram` image — never the pure-RAM cpio path.
    if args.init.is_image() && args.ram {
        bail!("--init {} is incompatible with --ram", args.init);
    }
    if args.kernel.is_image() && args.ram {
        bail!("{} is incompatible with --ram", kernel_flag(&args.kernel));
    }
    // The recording outlives nothing without a state dir: an ephemeral run's work directory
    // goes with the run, log and all, and the VM is never registered for `vk atop` to find.
    if args.atop.is_some() && args.state_dir.is_none() {
        bail!(
            "--atop needs --state-dir: the recording lives in it, and `vk atop` finds the VM by it"
        );
    }
    // The image-init preinit applies the virtkit setup the image's own init won't do (the
    // guest's name, host volume mounts, symlinks, the ssh/exec serves, the compose control fs,
    // env, and an eth0 bridge on the run-assigned address) before it hands PID 1 over. The
    // host-exec channel and an interactive pty (--shell or -t) are not wired for an image
    // PID 1 yet, and an idle watchdog has nothing to power the VM off once the image owns
    // PID 1 — reject them rather than silently ignore.
    // Named on its own, because unlike the rest it has somewhere to send the operator: the
    // image's init leaves no agent at PID 1 to fork the sampler, but the reparented agent
    // still serves the exec channel, which is what an attach records over.
    if args.init.is_image() && args.atop.is_some() {
        bail!(
            "--init {} does not support --atop — boot the VM, then record it with \
             `vk atop <dir>`",
            args.init
        );
    }
    if args.init.is_image() && args.image_command {
        bail!(
            "--image-command needs vk-agent as PID 1; `--init {}` hands PID 1 to the image",
            args.init
        );
    }
    if args.init.is_image() {
        let unsupported = [
            (args.host_exec, "--host-exec"),
            (args.shell, "--shell"),
            (args.tty, "-t"),
            (
                args.inactivity_timeout_secs.is_some(),
                "--inactivity-timeout",
            ),
        ]
        .into_iter()
        .filter(|(set, _)| *set)
        .map(|(_, name)| name)
        .collect::<Vec<_>>();
        if !unsupported.is_empty() {
            bail!(
                "--init {} does not support {} yet",
                args.init,
                unsupported.join(", ")
            );
        }
    }
    // A Dockerfile boot reuses the build pipeline: build (or cache-restore, with a
    // registry) the target into an ext4, then boot it through the disk path below — so
    // `run -f Dockerfile` needs no explicit `--out` ext4. Otherwise fetch the rootfs tar
    // (docker export / registry pull) and assemble the boot medium.
    // The image's environment (PATH, etc.) applied to the guest command so it runs like
    // `docker run` does — e.g. the base image's PATH puts `cargo` in scope. For a `-f`
    // Dockerfile boot it is the target stage's accumulated ENV; for an image boot it is the
    // image's configured `Config.Env`.
    // Compose is loaded up front: a --primary primary replaces the image/-f
    // rootfs below, and the (remaining) services boot as siblings further down.
    // Timing breakdown for the run's own phases (source pull, boot media, boot, exec),
    // rendered when the run finishes. A `-f` Dockerfile build reports its own breakdown
    // separately (via the build pipeline).
    let timings = Timings::new();
    let mut compose_units = load_compose(args, work)?;
    apply_service_overrides(
        &mut compose_units,
        &args.service_cpus,
        &args.service_mem,
        &args.service_nics,
    )?;
    default_reclaim(&mut compose_units, args.reclaim);
    default_dax(&mut compose_units, args.dax);
    let mut image_env: Vec<(String, String)> = Vec::new();
    // The image's entrypoint, cmd and workdir, applied to the guest command like
    // `docker run`: the entrypoint is prepended to a trailing command, the workdir is
    // its cwd. `--init entrypoint` runs ENTRYPOINT and CMD as PID 1.
    // `--image-command` runs them through the agent when there's no trailing command.
    let mut image_entrypoint: Vec<String> = Vec::new();
    let mut image_cmd: Vec<String> = Vec::new();
    let mut image_workdir = String::new();
    // The --primary primary's merged config: env for the command, argv as the
    // default command, hostname for the guest.
    let mut primary: Option<vk_core::runcfg::RunConfig> = None;
    let mut primary_idx: Option<usize> = None;
    let mut primary_hostname: Option<String> = None;
    let mut primary_volumes: Vec<crate::compose::Volume> = Vec::new();
    // The primary's run user (a `-f` build's final image USER, or a --primary
    // service's merged user): a clean image is byte-clean (no injected
    // /etc/virtkit/user), so the boot config is the only carrier — dropping it
    // leaves the guest agent without a run user and the host-exec socket unchowned
    // (root-only). Set on both primary paths below; empty means root.
    let mut primary_user = String::new();
    // The --primary primary's own kernel axis (from its `x-virtkit` marker), merged with the
    // CLI axis below. None for a non-compose / non-primary boot.
    let mut primary_kernel: Option<KernelSource> = None;
    // Resolve the --primary primary's index up front — it drives both the unified compose
    // build below and the sibling provisioning later.
    if let Some(name) = &args.primary {
        primary_idx = Some(resolve_primary(&compose_units, name)?);
    }
    check_services(
        &compose_units,
        args.primary.as_deref(),
        &args.profiles,
        args.state_dir.as_deref(),
    )?;
    // Settled before any build, which a mismatch would otherwise wait out.
    let primary_unit = primary_idx.map(|i| &compose_units[i]);
    let eff_init = primary_init(args, primary_unit);
    let eff_handoff = effective_handoff(args, primary_unit, eff_init)?;
    let eff_login_env = effective_login_env(args, primary_unit);
    let eff_root = effective_root(args, primary_unit, eff_init)?;
    // The guest's ~/.ssh/config is written over the exec channel once that answers, which can
    // be after the agent remounted `/` read-only and before the image's init remounts it rw.
    if eff_root == RootMode::Ro && (!args.ssh_hosts.is_empty() || args.ssh_guest_config.is_some()) {
        bail!(
            "`root: ro` cannot take --ssh-host or [dev.ssh]: they write the guest's ~/.ssh/config \
             once it is up, when its root may still be read-only"
        );
    }
    // The primary's image identity and root persistence, read off its compose unit exactly as
    // a sibling's are off its `Provisioned` — so `persist_root` and `overlay,persist` key on,
    // and reset with, the same image changes whichever role the service boots in.
    let primary_image_id: Option<String> = match primary_idx {
        Some(i) => Some(crate::units::unit_image_id(
            cfg,
            state_dir,
            &args.build_args,
            &compose_units[i],
        )?),
        None => None,
    };
    let primary_persist_root: Option<PathBuf> =
        primary_idx.and_then(|i| compose_units[i].persist_root_backing.clone());
    if primary_persist_root.is_some() && args.ram {
        bail!(
            "x-virtkit.persist_root needs a root disk; --ram boots the rootfs from RAM with none"
        );
    }
    // Lock the root before building to avoid wasted work. The VMM inherits this lock with `disk_locks`.
    let root_lock = primary_persist_root
        .as_deref()
        .map(crate::units::lock_persist_root)
        .transpose()?;
    if args.boot_disk.is_some() {
        if !eff_init.is_image() {
            bail!("--boot-disk needs --init image|entrypoint");
        }
        if let Some(extra) = &args.boot_cmdline {
            check_boot_cmdline(extra)?;
            if args.boot_timeout_secs < MIN_INITRD_BOOT_TIMEOUT_SECS {
                bail!(
                    "--boot-cmdline needs --boot-timeout {MIN_INITRD_BOOT_TIMEOUT_SECS} or more: \
                     the disk's initrd may unlock and wait for its root"
                );
            }
        }
        // The disk is the machine's root: a persistent root beside it would go unused.
        if primary_persist_root.is_some() {
            bail!("--boot-disk is the machine's root; a persist_root primary keeps another");
        }
        // The disk's /boot names the kernel: a primary's own would be silently set aside.
        if let Some(unit) = primary_unit.filter(|u| u.kernel != KernelSource::Default) {
            bail!(
                "--boot-disk boots the kernel in the disk's /boot: drop x-virtkit.kernel from \
                 service {}",
                unit.name
            );
        }
    }
    if let (Some(root), Some(fstype)) = (&args.root_image, root_fstype) {
        let kernel = effective_kernel(&args.kernel, primary_unit.map(|u| &u.kernel));
        // Only the preinit boot (an image init or an image kernel) mounts the root itself.
        if !(eff_init.is_image() || kernel.is_image()) {
            bail!("--root-image needs --init image|entrypoint or --kernel image");
        }
        // persist_root journals an ext4 disk and resets it when the primary image
        // changes. Replacing the external root would leave that identity unchanged.
        if primary_persist_root.is_some() {
            bail!("--root-image replaces the root a persist_root primary keeps");
        }
        crate::fullvm::check_root_kernel(root, fstype, &kernel)?;
    }
    // A kernel image (`--kernel-from`, or the primary's `kernel: {from}`) resolves through the
    // shared image cache as a service's `image:` does — before any build, so a bad reference
    // costs none — and stays referenced for the run. `--ram` refuses an image kernel below,
    // so it pulls none.
    let (kernel_image, _kernel_image_guard) = if args.ram {
        None
    } else {
        crate::units::kernel_image(
            &effective_kernel(&args.kernel, primary_unit.map(|u| &u.kernel)),
            |image| crate::image::resolve_ref(cfg, state_dir, image),
        )?
    }
    .unzip();
    // `overlay,persist` is deliberately not refused under `--ram`: its upper is its own disk, so
    // an ephemeral RAM root with a persistent data volume is a coherent combination, unlike
    // `persist_root`, which is the root disk `--ram` removes.

    // Build every compose image the run needs in ONE unified build — the --primary primary
    // (-> root.qcow2) and every sibling (-> svc-<name>/image.ext4) — so stages shared across
    // the compose Dockerfile build or restore once for the whole set instead of once per
    // pass. Empty (and skipped) for a non-compose boot; the primary's config is read out of
    // it just below, the siblings' by plan_services further down.
    let compose_built = if args.compose.is_some() {
        build_compose_images(args, work, kernel, agent, &compose_units, primary_idx)?
    } else {
        std::collections::HashMap::new()
    };

    let dockerfile_ext4 = if let Some(name) = &args.primary {
        let unit = &compose_units[primary_idx.expect("primary_idx resolved when --primary set")];
        let built = compose_built
            .get(name)
            .with_context(|| format!("internal: primary service {name} not built"))?;
        let cfg = crate::compose::merged_config(&built.config, unit);
        image_env = cfg.env.clone();
        image_entrypoint = cfg.entrypoint.clone();
        image_cmd = cfg.cmd.clone();
        image_workdir = cfg.workdir.clone();
        primary_user = cfg.user.clone();
        primary_hostname = Some(unit.hostname.clone());
        primary_volumes = unit.volumes.clone();
        primary_kernel = Some(unit.kernel.clone());
        primary = Some(cfg);
        Some(work.join("root.qcow2"))
    } else if args.dockerfiles.is_empty() {
        None
    } else {
        let out = work.join("root.qcow2");
        let opts = dockerfile_build_options(args, kernel, agent, out.clone(), cfg.build.jobs);
        let built = crate::build::build(&opts)?;
        primary_user = built.config.user;
        image_env = built.config.env;
        image_entrypoint = built.config.entrypoint;
        image_cmd = built.config.cmd;
        image_workdir = built.config.workdir;
        Some(out)
    };
    if args.state_dir.is_some() && dockerfile_ext4.is_some() {
        // Best-effort: a dir left unnoted only keeps its root image until removed by hand.
        let _ = crate::rundirs::record(work);
    }

    // What this run costs the host, reported with the breakdown below (see `usage`). Started
    // here, after any `-f`/`--primary` build: that build reports its own line, and a window
    // spanning it would nest the two meters — a nested pair is attributable to neither, so
    // neither line would print. An eagerly started `build:` sibling below can still build
    // inside this window, which withholds both lines for the same reason.
    let meter = crate::usage::Meter::start();

    let eff_kernel = effective_kernel(&args.kernel, primary_kernel.as_ref());
    // The CLI axis was rejected far above, before the build; this catches a --primary
    // service whose own x-virtkit marker selects an image PID 1, checked on the merged axes
    // just computed above (like the --ram guard a few lines below).
    if args.inactivity_timeout_secs.is_some() && eff_init.is_image() {
        bail!("a service's x-virtkit `init: {eff_init}` is incompatible with --inactivity-timeout");
    }
    // Effective primary sizing, same precedence as the axes: an explicit --cpus/--mem
    // overrides the --primary service's own x-virtkit sizing (which already carries
    // any --service-cpus/--service-mem override); absent both, the run defaults.
    let (marker_cpus, marker_mem, marker_reclaim, marker_dax) = primary_idx
        .map(|i| {
            (
                compose_units[i].cpus,
                compose_units[i].mem.clone(),
                compose_units[i].reclaim,
                compose_units[i].dax,
            )
        })
        .unwrap_or((None, None, None, None));
    let cpus = args
        .cpus
        .or(marker_cpus)
        .unwrap_or(crate::units::DEFAULT_CPUS);
    let mem = args
        .mem
        .clone()
        .or(marker_mem)
        .unwrap_or_else(|| crate::units::DEFAULT_MEM.to_string());
    let nested = effective_nested(
        args.nested,
        primary_nested_marker(&compose_units, primary_idx),
    );
    // `--tap` over the primary service's `x-virtkit.tap`, ranked like the sizing axes.
    let primary_tap = args
        .tap
        .clone()
        .or_else(|| primary_idx.and_then(|i| compose_units[i].tap.clone()));
    // These live on the switch, which a tap guest's default route no longer goes through.
    // Only the primary is pointed at the registry proxy; any tap guest escapes the rest.
    if primary_tap.is_some()
        && let Some(proxy) = &args.registry_proxy
    {
        bail!(
            "{} needs the switch as the guest's route; drop the tap",
            proxy.asked_as()
        );
    }
    let any_tap = primary_tap.is_some() || compose_units.iter().any(|u| u.tap.is_some());
    if any_tap {
        check_tap_bypass(args)?;
    }
    check_taps(
        cfg,
        primary_tap.as_ref(),
        args.net,
        &compose_units,
        primary_idx,
    )?;
    // The pinned/explicit kernel `fullvm::prepare` boots on for a non-image kernel axis
    // (Default or Path). A CLI `--kernel <path>` was already resolved into `kernel` by
    // `run()`; a marker `kernel: <path>` (when the CLI left kernel Default) is resolved
    // here so a per-service kernel file also works for the primary.
    let pinned_kernel: PathBuf = match &eff_kernel {
        KernelSource::Path(p) if args.kernel == KernelSource::Default => p.clone(),
        _ => kernel.to_path_buf(),
    };
    // The effective-axes counterpart of the CLI `--ram` guards above: a primary whose
    // marker (not the CLI flag) selects an image axis also needs an ext4, never the cpio
    // path. `--primary` forces the ext4 disk path anyway, so this only ever fires if that
    // invariant is broken — a belt-and-braces check on the merged axes.
    if args.ram && (eff_init.is_image() || eff_kernel.is_image()) {
        let mut axes = Vec::new();
        if eff_init.is_image() {
            axes.push(format!("`init: {eff_init}`"));
        }
        if let KernelSource::Image(image) = &eff_kernel {
            axes.push(format!("`kernel: {image}`"));
        }
        bail!(
            "a service's x-virtkit {} is incompatible with --ram",
            axes.join(" / ")
        );
    }

    // 1. the rootfs source (docker export or registry pull) for an image boot, unless a
    // Dockerfile build already produced the ext4 above. The rootfs tar itself never
    // exists as a file — step 2 streams it straight into the cpio/ext4 builder.
    let source = match dockerfile_ext4 {
        None => {
            let t_source = Instant::now();
            let source = resolve_source(args).await?;
            timings.record(Phase::SourcePull, "", t_source.elapsed());
            // Inherit the image's configured environment (PATH etc.), entrypoint and
            // workdir for the guest command, as `docker run` does.
            let cfg = source.run_config().await?;
            image_env = cfg.env;
            // The USER too: it is what `--init entrypoint` hands the entrypoint over as, and
            // the boot config below is its only carrier on the preinit path.
            primary_user = cfg.user;
            image_entrypoint = cfg.entrypoint;
            image_cmd = cfg.cmd;
            image_workdir = cfg.workdir;
            Some(source)
        }
        Some(_) => None,
    };
    // Every path that can carry an image config has now read one, so this is where the
    // entrypoint axis can be checked: it has PID 1 exec the image's entrypoint, and an image
    // naming none leaves it nothing to become — the guest would boot the init instead, the
    // silent skip this axis exists to end. Refused here, where the operator reads it, rather
    // than warned about on a guest console a successful run never prints. Read off the
    // merged config, so a compose `entrypoint:`/`command:` counts as naming one.
    if eff_init == InitSource::Entrypoint && image_entrypoint.is_empty() && image_cmd.is_empty() {
        // The axis can reach here from the flag or from a --primary service's marker, or
        // both; the flag overrides every marker, so name it in preference.
        let axis = if args.init == InitSource::Entrypoint {
            "--init entrypoint"
        } else {
            "a service's x-virtkit `init: entrypoint`"
        };
        bail!("{axis} needs an image with an ENTRYPOINT or CMD — this one declares neither");
    }
    // We reject `--init image|entrypoint` before the build. Only `--primary` can
    // also set the init mode, and the CLI forbids it with `--image-command`.
    if args.image_command && image_entrypoint.is_empty() && image_cmd.is_empty() {
        bail!(
            "--image-command needs an image with an ENTRYPOINT or CMD — this one declares neither"
        );
    }
    // --env/--env-file extras, upserted so they win over the image env — both in
    // the command `drive` sends and in the guest's boot config on the media below.
    upsert_env(&mut image_env, &args.env);
    check_guest_env(&image_env)?;

    // 2. assemble the boot medium (virtkit-agent injected as PID 1). The media are unlinked
    // scratch fds — `media` keeps them open (their /proc/self/fd paths must resolve until
    // the VMM child has spawned), `pass_fds` hands them across the exec — so a killed run
    // cannot leak them.
    let mut media: Vec<crate::scratch::ScratchFile> = Vec::new();
    let mut pass_fds: Vec<i32> = Vec::new();
    let mut medium = |name: &str| -> Result<PathBuf> {
        let s = crate::scratch::scratch(work, name)?;
        let path = s.path.clone();
        pass_fds.push(s.fd());
        media.push(s);
        Ok(path)
    };
    let t_media = Instant::now();
    // The kernel the VM boots on. Normally the pinned kernel passed in; when the
    // kernel axis is `image`, fullvm::prepare below overrides it with the kernel
    // extracted from the image.
    let mut boot_kernel = pinned_kernel.clone();
    // Either non-default axis boots via the preinit initramfs: the image's own init
    // needs the agent-as-/init handoff, and a modular image kernel needs the module
    // initramfs. A default/default run keeps the existing non-image branches below.
    // The axes are the merged effective values (CLI force > primary marker > default).
    // Keep the disk and vk archive paths so the keeper can refresh the boot media on reset.
    let mut boot_disk: Option<crate::bootdisk::BootDisk> = None;
    let (mut disks, initramfs, mut cmdline): (Vec<crate::vmm::Disk>, Option<PathBuf>, String) =
        if let Some(disk) = &args.boot_disk {
            // The disk supplies the kernel and root partition. The image supplies only the run config.
            let disk = std::fs::canonicalize(disk)
                .with_context(|| format!("--boot-disk {}: cannot access", disk.display()))?;
            let boot_cfg = vk_core::runcfg::RunConfig {
                workdir: image_workdir.clone(),
                entrypoint: image_entrypoint.clone(),
                cmd: image_cmd.clone(),
                handoff: eff_handoff.clone(),
                ..session_config(&image_env, &primary_user, &eff_login_env)
            };
            let vk_cpio = medium("vk.cpio")?;
            crate::bootdisk::build_vk_cpio(agent, &boot_cfg, &vk_cpio)?;
            let kernel_medium = medium("vmlinuz")?;
            let preinit = medium("initramfs.cpio")?;
            let bd = crate::bootdisk::BootDisk {
                disk: disk.clone(),
                vk_cpio,
                own_root: args.boot_cmdline.is_none(),
            };
            // Read once here so a disk vk cannot boot fails the run, not the boot child.
            let resolved = crate::bootdisk::resolve(&bd, &kernel_medium, &preinit)
                .with_context(|| format!("--boot-disk {}", disk.display()))?;
            println!(
                "virtkit: booting {} from the /boot of {}",
                resolved.release,
                disk.display()
            );
            // The partition numbers can change across a reboot. For a direct mount the
            // agent reads this launch's root device from the initrd. With --boot-cmdline,
            // the guest initrd mounts the requested root (e.g. LVM on LUKS) for the agent.
            let root = match &args.boot_cmdline {
                // Override a caller's `ro` for setup and `prepare`. `--root ro`
                // appends a final `ro` for the handoff.
                Some(extra) => format!(
                    "VIRTKIT_BOOT=initrd VIRTKIT_INITRD_TIMEOUT={} {extra} rw",
                    args.boot_timeout_secs - 10
                ),
                None => "VIRTKIT_BOOT=disk VIRTKIT_PIVOT=disk".to_string(),
            };
            boot_kernel = kernel_medium;
            boot_disk = Some(bd);
            let mut kcmd = format!(
                "console=ttyS0 pci=conf1 rdinit=/{} {root} VIRTKIT_VSOCK_PORT={VSOCK_PORT} \
                 VIRTKIT_HOSTNAME={} VIRTKIT_KERNEL=image",
                crate::bootdisk::AGENT_PATH,
                primary_hostname.as_deref().unwrap_or(PRIMARY_HOSTNAME)
            );
            kcmd.push_str(&eff_init.handoff_tokens());
            kcmd.push_str(eff_root.cmdline_token());
            (
                vec![crate::vmm::Disk::for_image(disk, false)?],
                Some(preinit),
                kcmd,
            )
        } else if eff_init.is_image() || eff_kernel.is_image() {
            // Boot via the preinit initramfs. First get the raw ext4: a `-f` build already
            // produced one (dockerfile_ext4), otherwise build root.ext4 from the image
            // source exactly as the disk path below does.
            let ext4 = if let Some(ext4) = &dockerfile_ext4 {
                ext4.clone()
            } else {
                crate::quiet::note!("virtkit: building ext4 rootfs");
                let rootfs = medium("root.ext4")?;
                let source = source.as_ref().expect("an image boot resolved a source");
                source
                    .stream_tar(work, |tar, hints| {
                        // The preinit boot keeps the image byte-clean: the agent rides the
                        // preinit initramfs, not the rootfs, so nothing is injected here. Leave a
                        // small free-space margin so the exact-fit estimate never trips.
                        crate::ext4::build_from_tar_stream(
                            tar,
                            &[],
                            hints.image_bytes(),
                            16384, // 64 MiB slack for the guest's own writes at boot
                            Some(hints.inode_count()),
                            &crate::ext4::FsId {
                                with_journal: true,
                                ..Default::default()
                            },
                            &rootfs,
                        )
                    })
                    .await?;
                rootfs
            };
            // Build the preinit initramfs (agent as /init that insmods any modules, pivots,
            // then execs whatever the init axis names); with --kernel image also extract the
            // image's kernel. The boot config carries what the agent needs before it hands
            // PID 1 over: the effective env, and the image's entrypoint+cmd+workdir, which
            // `--init entrypoint` execs as PID 1 (the other axes exec /sbin/init and ignore
            // them), and the argv `--init image` execs instead of a bare /sbin/init.
            let boot_cfg = vk_core::runcfg::RunConfig {
                workdir: image_workdir.clone(),
                entrypoint: image_entrypoint.clone(),
                cmd: image_cmd.clone(),
                handoff: eff_handoff.clone(),
                ..session_config(&image_env, &primary_user, &eff_login_env)
            };
            let kernel_medium = medium("vmlinuz")?;
            let preinit = medium("initramfs.cpio")?;
            // With --kernel image, the image's ext4 supplies the kernel and modules
            // even when the root filesystem comes from another disk; a kernel image supplies
            // them instead when one was named.
            let boot = crate::fullvm::prepare(
                kernel_image.as_ref().unwrap_or(&ext4),
                agent,
                &kernel_medium,
                &preinit,
                Some(&boot_cfg),
                &eff_kernel,
                &pinned_kernel,
                crate::fullvm::root_fs_modules(root_fstype.unwrap_or("ext4")),
            )?;
            // Check before starting services or creating the atop recording.
            crate::fullvm::check_virtiofs(
                boot.no_virtiofs.as_deref(),
                shares_directories(args, &primary_volumes),
                if primary_unit.is_some() {
                    "the run's shared directories (--volume, --workdir, --atop, the service's \
                     compose volumes)"
                } else {
                    "the run's shared directories (--volume, --workdir, --atop)"
                },
                &kernel_remedy(&args.kernel, primary_kernel.as_ref(), &eff_kernel),
            )?;
            let root = args.root_image.clone().unwrap_or_else(|| ext4.clone());
            boot_kernel = boot.kernel;
            // The root disk: a `persist_root` primary boots its standalone persistent qcow2 —
            // the very disk a `persist_root` sibling boots, kept across starts and reset when
            // the image changes. Otherwise a throwaway qcow2 CoW over the read-only backing
            // (writable raw fails on tmpfs), fresh every run.
            let overlay = match (&primary_persist_root, &primary_image_id) {
                (Some(backing), Some(id)) => {
                    crate::compose::ensure_persist_root(backing, &ext4, id)
                        .context("persistent root")?
                }
                _ => {
                    let overlay = medium("overlay.qcow2")?;
                    crate::qcow2::create_overlay(&overlay, &root)?;
                    overlay
                }
            };
            // Base handoff cmdline; the per-axis tokens are appended below so the guest
            // agent and the console gating can each read the axis that concerns them.
            let mut kcmd = format!(
                "console=ttyS0 pci=conf1 VIRTKIT_PIVOT=/dev/vda \
                 VIRTKIT_VSOCK_PORT={VSOCK_PORT} VIRTKIT_HOSTNAME={}",
                primary_hostname.as_deref().unwrap_or(PRIMARY_HOSTNAME)
            );
            // A modular image kernel has no early hvc0: keep console on ttyS0 (see the
            // console gating in libkrun_sys). The pinned kernel has hvc0, so kernel==default
            // leaves the rewrite in place.
            if eff_kernel.is_image() {
                kcmd.push_str(" VIRTKIT_KERNEL=image");
            }
            // Who takes PID 1 after the handoff. When init==default the agent stays PID 1
            // and pivots via the existing VIRTKIT_PIVOT path — the fragment is then empty.
            kcmd.push_str(&eff_init.handoff_tokens());
            kcmd.push_str(eff_root.cmdline_token());
            (
                vec![crate::vmm::Disk::overlay(overlay)],
                Some(boot.initramfs),
                kcmd,
            )
        } else if !args.ram || dockerfile_ext4.is_some() {
            // A clean ext4 — a Dockerfile build's export, or the image converted here — booted
            // the way the builder boots its own stages: a minimal initramfs holds the agent as
            // `/init`, which pivots into the ext4 at /dev/vda, so the booted image stays
            // byte-clean. The boot config carries the effective env (image/stage/service ENV +
            // --env extras) and rides that initramfs, never the root disk: its values may be
            // secrets. The agent applies it and publishes it under /run for login shells.
            let ext4 = if let Some(ext4) = &dockerfile_ext4 {
                ext4.clone()
            } else {
                crate::quiet::note!("virtkit: building ext4 rootfs");
                let rootfs = medium("root.ext4")?;
                let source = source.as_ref().expect("an image boot resolved a source");
                source
                    .stream_tar(work, |tar, hints| {
                        crate::ext4::build_from_tar_stream(
                            tar,
                            &[],
                            hints.image_bytes(),
                            0,
                            Some(hints.inode_count()),
                            &crate::ext4::FsId {
                                with_journal: true,
                                ..Default::default()
                            },
                            &rootfs,
                        )
                    })
                    .await?;
                rootfs
            };
            let cpio = medium("initramfs.cpio")?;
            let boot_cfg = session_config(&image_env, &primary_user, &eff_login_env);
            crate::initramfs::build_agent_initramfs_with_config(agent, Some(&boot_cfg), &cpio)?;
            // The root disk, as on the image-axis path above: persistent for a `persist_root`
            // primary, else a throwaway qcow2 CoW over the read-only backing (writable raw
            // fails on tmpfs).
            let overlay = match (&primary_persist_root, &primary_image_id) {
                (Some(backing), Some(id)) => {
                    crate::compose::ensure_persist_root(backing, &ext4, id)
                        .context("persistent root")?
                }
                _ => {
                    let overlay = medium("overlay.qcow2")?;
                    crate::qcow2::create_overlay(&overlay, &ext4)?;
                    overlay
                }
            };
            (
                vec![crate::vmm::Disk::overlay(overlay)],
                Some(cpio),
                format!(
                    "console=ttyS0 rdinit=/init VIRTKIT_PIVOT=/dev/vda \
                     VIRTKIT_HOSTNAME={} VIRTKIT_VSOCK_PORT={VSOCK_PORT}",
                    primary_hostname.as_deref().unwrap_or(PRIMARY_HOSTNAME)
                ),
            )
        } else {
            // --ram: the image itself is the initramfs, with the agent and the boot config
            // injected into it. The agent unlinks the config once read; nothing here is on a
            // disk.
            crate::quiet::note!("virtkit: building cpio initramfs");
            let boot_cfg = session_config(&image_env, &primary_user, &eff_login_env);
            let env_config = scratch_boot_config(work, &boot_cfg)?;
            let injects: [(&str, &Path, u16); 2] = [
                (vk_core::runcfg::INITRAMFS_PATH, &env_config.path, 0o600),
                (crate::initramfs::CMDRUNNER_PATH, agent, 0o755),
            ];
            let cpio = medium("initramfs.cpio")?;
            let source = source.as_ref().expect("an image boot resolved a source");
            source
                .stream_tar(work, |tar, _| {
                    crate::initramfs::build_initramfs_injecting(tar, &injects, &cpio)
                })
                .await?;
            // The kernel unpacks the cpio into the rootfs tmpfs, which is capped at
            // half of MemTotal — and MemTotal itself excludes the RAM still holding
            // the archive. So a cpio boot needs roughly (2 * unpacked + archive) ≈
            // three times the initramfs size, plus working room; with less, the
            // unpack hits ENOSPC and the guest dies before its console comes up
            // (an empty-log "exited during boot"). Refuse up front instead.
            let initramfs_mib = std::fs::metadata(&cpio)?.len() >> 20;
            let need_mib = initramfs_mib * 3 + 384;
            if let Some(mem_mib) = parse_mem_mib(&mem)
                && mem_mib < need_mib
            {
                bail!(
                    "the image unpacks to a {initramfs_mib} MiB initramfs, which does not fit \
                     in --mem {} — pass --mem {}G, or drop --ram to boot from a disk",
                    mem,
                    need_mib.div_ceil(1024),
                );
            }
            (
                Vec::new(),
                Some(cpio),
                format!(
                    "console=ttyS0 rdinit=/usr/local/bin/vk-agent \
                     VIRTKIT_HOSTNAME={PRIMARY_HOSTNAME} \
                     VIRTKIT_VSOCK_PORT={VSOCK_PORT}"
                ),
            )
        };
    timings.record(Phase::BootMedia, "", t_media.elapsed());

    // Idle page-cache trimming: the --primary service's own x-virtkit.reclaim (already
    // carrying --reclaim, which default_reclaim pushed into every marker-less unit), else
    // auto. The guest gives file cache it stopped using back to the host whenever it is not
    // under memory pressure. Linux run guests have a balloon in every init mode. The agent
    // forks both the trimmer and `serve` before handing PID 1 to the image.
    push_knob(
        &mut cmdline,
        &reclaim_cmdline(effective_reclaim(marker_reclaim, args.reclaim), &mem)?,
    );

    // The agent is PID 1 and receives no usable argv, so its exec-idle watchdog is
    // configured through the kernel cmdline. Zero deliberately adds no watchdog while
    // still making the host retain the detached VM after its startup command.
    if let Some(timeout) = args.inactivity_timeout_secs.filter(|timeout| *timeout > 0) {
        cmdline.push_str(&format!(" VIRTKIT_INACTIVITY_TIMEOUT={timeout}"));
    }

    // SSH-agent forwarding: tell the guest agent to present SSH_AUTH_SOCK and relay it over
    // a vsock port, which the host side (started below) bridges to the host's real agent —
    // either the whole agent (--ssh-agent) or a key-filtered subset (--ssh-host).
    let vsock = work.join("vsock.sock");
    let ssh = ssh_agent_setup(args);
    if ssh.is_some() {
        cmdline.push_str(&format!(" VIRTKIT_SSH_AGENT_PORT={SSH_AGENT_VSOCK_PORT}"));
    }

    // --ssh: the guest agent serves SSH over vsock (no sshd in the image). The
    // authorized keys ride the kernel cmdline whitespace-free as `type:base64`;
    // sessions run as --ssh-user (default root — the only user every image is
    // guaranteed to have).
    if args.ssh {
        // --ssh-client authorises only its managed key by default; loading ~/.ssh as well
        // would grant more identities than requested. Explicit --ssh-key values still apply.
        let mut keys = if args.ssh_keys.is_empty() && !args.ssh_client {
            default_ssh_pubkeys()?
        } else {
            args.ssh_keys.clone()
        };
        if args.ssh_client {
            keys.push(provision_ssh_client(
                args,
                work,
                &vsock,
                &compose_units,
                &primary_volumes,
            )?);
        }
        cmdline.push_str(&format!(
            " VIRTKIT_SSH=1 VIRTKIT_SSH_KEYS={} VIRTKIT_SSH_USER={}",
            encode_ssh_keys(&keys)?,
            args.ssh_user
        ));
    }

    // The subnet fixes the gateway and the primary's eth0 address; `spawn_vm_switch` derives
    // the same pair, so `vk list` can report the address straight from the registry.
    let (gw, prefix, primary_ip) = crate::net::switch_addrs(RUN_SUBNET)?;

    // Compose services: sibling unit VMs on the run switch, resolvable by alias
    // over its DNS, torn down with the run.
    let mut planned = plan_services(
        args,
        cfg,
        state_dir,
        work,
        &compose_units,
        primary_idx,
        Some(primary_ip),
    )?;
    plan_taps(&mut planned, primary_tap.as_ref())?;
    let start_deps = start_deps(&planned);
    // With sibling services under management, the agent exposes their control
    // plane at /run/vk/services (a FUSE bridge to the manager over vsock).
    if !planned.units.is_empty() {
        cmdline.push_str(" VIRTKIT_CTL=1");
    }

    // Snapshot the sibling services for the VM registry (see vms.rs) before the manager takes
    // ownership of `planned`. The recipe's image is the address provisioning predicted, which is
    // all that is known at this point; every `build:` sibling materializes at its first start
    // and adopts whatever entry its build settles on, so the address is taken from the manager
    // below for the starts that have already run, and corrected by `vms::note_service_image`
    // for the ones that come later over the control plane.
    let mut service_entries = service_entries(args, &planned);

    // --host-exec: the guest agent presents /run/vk/host.sock, relayed over vsock
    // to a host-side `vk-agent serve` (spawned after boot, below).
    let service_exec = wants_service_exec(args, !planned.units.is_empty());
    if args.host_exec || service_exec {
        cmdline.push_str(&format!(" VIRTKIT_HOST_EXEC_PORT={HOST_EXEC_PORT}"));
    }
    // The manager reads back what the host keeps in the state dir: the services' sockets,
    // and a `vk dev` environment's endpoint records.
    if service_exec || args.dev_endpoints {
        check_service_exec_state_dir(
            work,
            primary_volumes
                .iter()
                .chain(&args.volumes)
                .chain(compose_units.iter().flat_map(|u| &u.volumes)),
            args.workdir.as_deref(),
        )?;
    }
    if service_exec {
        cmdline.push_str(&format!(" {}=1", vk_core::service_exec::CMDLINE_KEY));
        // The command carries the image's PATH: keep the agent on it, last, where the
        // agent puts it for everything else.
        if let Some((_, path)) = image_env.iter_mut().find(|(k, _)| k == "PATH")
            && !path.split(':').any(|d| d == GUEST_AGENT_DIR)
        {
            path.push(':');
            path.push_str(GUEST_AGENT_DIR);
        }
    }

    // Lock the primary's `disk` volumes and `overlay,persist` uppers before starting the switch
    // or services so a busy one leaves no processes to stop. The VMM inherits the run's locks
    // until it exits.
    let disk_locks = crate::units::lock_disk_volumes(primary_volumes.iter().chain(&args.volumes))?;

    // Networking: a userspace `vk switch` gives the guest egress — attached as virtio-net
    // NICs; the agent takes the static address from the cmdline fragment.
    // With services it also pre-listens on their sockets and answers their aliases.
    let mut net_attach: Option<crate::vmm::SwitchAttach> = None;
    // Request poweroff for writable `disk` and `overlay,persist` volumes, `--disk` images
    // and persistent roots. Throwaway overlays discard writes and host shares already
    // belong to the host, so those alone need no poweroff.
    let persistent = primary_volumes.iter().chain(&args.volumes).any(keeps_disk)
        || primary_persist_root.is_some()
        || args.extra_disks.iter().any(|(_, readonly)| !readonly)
        || boot_disk.is_some();
    // Keep SIGINT away from the VMMs and switch so `signals` can shut down guests
    // before they lose pending writes.
    let orderly = persistent || planned.units.iter().any(|(_, _, unit)| keeps_disks(unit));
    if orderly {
        crate::spawn::isolate_helpers();
    }
    let mut switch = if args.net {
        // Opt-in credential proxy: run a host-local proxy that injects the runner's
        // registry credentials, and redirect the guest's `registry.vk` (a sentinel
        // class-E address the switch special-cases) to it — the job stays credential-free.
        // The switch redirects by destination, so every guest routed through it — a compose
        // sibling as much as the primary — reaches what the proxy lends: a run's proxy is
        // the whole run's, `vk dev`'s shared caches included.
        let mut hosts = planned.hosts.clone();
        let registry_proxy = match &args.registry_proxy {
            Some(proxy) => {
                const SENTINEL: std::net::Ipv4Addr = std::net::Ipv4Addr::new(240, 0, 0, 1);
                let cfg = match proxy {
                    RegistryProxy::Upstream(upstream) => {
                        crate::regproxy::ProxyCfg::from_parts(upstream, cli_creds(args)?)?
                    }
                    // Served by this run for as long as it lasts: runs share the store,
                    // each with a server and a credential of its own.
                    RegistryProxy::Areas { aliases, asked_as } => {
                        crate::sharedcache::serve(&crate::sharedcache::store_root()?, aliases)
                            .await
                            .with_context(|| format!("serving the shared cache ({asked_as})"))?
                    }
                };
                let socket = crate::regproxy::spawn(cfg).await?;
                hosts.push(("registry.vk".to_string(), SENTINEL.to_string()));
                cmdline.push_str(" VIRTKIT_REGISTRY=registry.vk");
                Some((SENTINEL, socket))
            }
            None => None,
        };
        let egress = switch_egress(args)?;
        let mut unrouted = planned.unrouted.clone();
        if primary_tap.is_some() {
            unrouted.push(primary_ip);
            unrouted.extend_from_slice(&planned.primary_extra_ips);
        }
        let (child, attach) = spawn_vm_switch(
            &vsock,
            work,
            NET_VSOCK_PORT,
            egress.allow_ip,
            egress.allow_name,
            &planned.listen,
            &planned.primary_extra_ips,
            &hosts,
            &planned.reservations,
            &unrouted,
            registry_proxy,
            args.audit_egress.then(|| work.join(AUDIT_LOG)),
            Some(work.join(NET_BYTES)),
            None,
            egress.restrict,
            None,
            None,
            egress.file,
            crate::prio::Prio::Normal,
        )
        .await?;
        match &primary_tap {
            Some(tap) => {
                let mut switch = vec![primary_ip];
                switch.extend_from_slice(&planned.primary_extra_ips);
                let primary = primary_ip.to_string();
                let hosts: Vec<(String, String)> = planned
                    .hosts
                    .iter()
                    .filter(|(_, ip)| *ip != primary)
                    .cloned()
                    .collect();
                cmdline.push_str(&tap.cmdline(&switch, prefix, &hosts));
            }
            None => cmdline.push_str(&attach.cmdline),
        }
        net_attach = Some(attach);
        Some(child)
    } else {
        if let Some(proxy) = &args.registry_proxy {
            bail!(
                "{} requires --net: the guest reaches the credential proxy through the \
                 switch's sentinel redirect, which only exists with networking",
                proxy.asked_as()
            );
        }
        None
    };
    if !args.net
        && let Some(tap) = &primary_tap
    {
        cmdline.push_str(&tap.cmdline(&[], prefix, &[]));
    }

    // Hand every declared unit to the manager, then boot the eager set through
    // it, dependencies first, once the switch listens. No readiness wait (the
    // compose contract): the run command retries its first connect. The same
    // manager later serves the primary's control plane (start/stop on demand), which a
    // `vk dev` primary also lists its endpoints over, services or none.
    let manager = if planned.units.is_empty() && !args.dev_endpoints {
        None
    } else {
        Some(std::sync::Arc::new(crate::manager::Manager::new(
            kernel.to_path_buf(),
            NET_VSOCK_PORT,
            gw,
            agent.to_path_buf(),
            manager_build_opts(args, kernel, agent),
            crate::manager::ManagerDirs {
                cache: state_dir.to_path_buf(),
                // Only a pinned run files a registry entry, so only a pinned run has one to
                // correct — see the `register` call below.
                run: args.state_dir.as_ref().map(|_| registry_key(work)),
                dev_state: args.dev_endpoints.then(|| work.to_path_buf()),
            },
            cfg.image_cache_idle(),
            Duration::from_secs(args.boot_timeout_secs),
            planned.units,
        )))
    };
    // `vk stop` and the `--detach` parent's relay of an external kill send SIGTERM; a Ctrl-C
    // reaches a `--detach` child as SIGINT (it shares the terminal's foreground group until
    // the guest is ready). Either signal's default action would end the run at once, leaving
    // the guests to the VMM's parent-death signal and skipping the host-side teardown (the
    // poweroff request, the registry and mount cleanup, the summaries). Both are heard from
    // here on, through the services' starts, and routed through teardown, as is an output whose
    // reader has gone (`output_closed`).
    // The output only once: still closed, it would end the second wait at once.
    let signals = |watch_output: bool| {
        // Register now so signals during boot are pending when this future is polled.
        let terminate = crate::shutdown::terminate_signal();
        let interrupt = crate::detach::interrupt(orderly);
        async move {
            tokio::select! {
                _ = terminate => Stopped(libc::SIGTERM),
                _ = interrupt => Stopped(libc::SIGINT),
                _ = crate::shutdown::output_closed_if(watch_output) => Stopped(libc::SIGPIPE),
            }
        }
    };
    let signalled = signals(true);
    tokio::pin!(signalled);
    if let Some(mgr) = &manager
        && let Err(e) = start_eager(
            mgr,
            &planned.start,
            &start_deps,
            args.require_cached,
            signalled.as_mut(),
            || signals(false),
        )
        .await
    {
        let _again = orderly.then(|| end_on_ctrl_c(stop_code(&e).is_some()));
        mgr.stop_all();
        if let Some(mut c) = switch.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        mgr.finish_starts();
        return Err(e);
    }

    // `drive` runs the command in WORKDIR_MOUNT, a read-write virtiofs share of the live
    // host tree, so its outputs land on the host.
    let mut shares: Vec<crate::vmm::FsShare> = Vec::new();
    // The first workdir or directory bind maps the run user to the host user if the VMM
    // cannot switch ids (see `crate::runuser`). Look up names on the live root disk,
    // including `persist_root`. `--ram` has no disk and the lookup cannot read partitions
    // on `--boot-disk`.
    let root_disk = disks.first().map(|d| d.path.clone());
    let id_maps = std::cell::OnceCell::new();
    let bind_maps = || {
        id_maps
            .get_or_init(|| crate::runuser::bind_id_maps(&primary_user, root_disk.as_deref()))
            .clone()
    };
    // The DAX window each directory share gets: the guest maps the host page cache through
    // it instead of copying file data into its own, so a tree read twice is read once.
    let dax = dax_share(marker_dax, args.dax);
    // Host-side helpers killed by `teardown_run`: the socket forwarders.
    let mut aux_children: Vec<Child> = Vec::new();
    let mut virtiofs = String::new();
    if let Some(host_dir) = &args.workdir {
        // Validate workdirs like directory volume sources: the guest mounts a tree, not one file.
        let at = || format!("--workdir {}", host_dir.display());
        if crate::compose::require_shareable(host_dir).with_context(at)? {
            bail!("{}: the host path is a file, not a directory", at());
        }
        virtiofs.push_str(&format!("work:{WORKDIR_MOUNT}"));
        let (uid_map, gid_map) = bind_maps();
        shares.push(crate::vmm::FsShare {
            tag: "work".into(),
            host_dir: host_dir.clone(),
            read_only: false,
            dax,
            uid_map,
            gid_map,
            hidden_mode: 0,
            ignore: Default::default(),
            cache: args.workdir_cache,
        });
    }
    // A --primary primary gets its compose volumes, and any primary its `--volume`
    // flags, exactly like a sibling unit would: bind mounts over virtiofs.
    // Persistent state (a dev VM's ~/.vscode-server, say) is whatever binds to a
    // host dir — the VM itself stays throwaway.
    // A single-file bind can't be mounted onto the guest file path (virtio-fs shares a
    // directory); its share is served by the single-file fs, mounted at a hidden dir, and
    // symlinked into place — collected here and merged into VIRTKIT_SYMLINKS below.
    let mut file_bind_links: Vec<(String, String)> = Vec::new();
    // Tags the agent should mount behind a tmpfs-backed overlay (`-v host:guest:overlay`).
    let mut overlay_tags: Vec<String> = Vec::new();
    // `tag:/dev/vdN` per `overlay,persist` volume: the agent mounts that qcow2 disk as the
    // overlay's upper in place of a fresh tmpfs — as `units::boot_unit` does for a sibling.
    let mut overlay_disk_pairs: Vec<String> = Vec::new();
    // `disk` volumes: a virtio-blk device per volume (backing file created and formatted on
    // first use), named to the guest over the cmdline — see [`crate::units`]'s identical
    // handling for a compose sibling's own `disk` volumes.
    let mut disk_devices = String::new();
    // Give each socket volume a bridged vsock port and a tied host-side forwarder.
    let mut socket_specs: Vec<String> = Vec::new();
    let mut socket_ports: Vec<u32> = Vec::new();
    let mut socket_guests: Vec<PathBuf> = Vec::new();
    for (i, vol) in primary_volumes.iter().chain(&args.volumes).enumerate() {
        crate::compose::require_share_source(vol)?;
        if vol.socket {
            // Reject a second forwarder whose bind would orphan the first socket inode.
            let guest = crate::compose::normalized_guest(&vol.guest);
            if socket_guests.contains(&guest) {
                bail!("socket volume {}: declared twice", vol.guest);
            }
            let port = socket_volume_port(socket_ports.len(), &vol.guest)?;
            aux_children.push(crate::spawn::spawn_socket_forward(
                &vsock,
                port,
                &vol.host,
                &work.join(format!("socket-fwd-{port}.log")),
            )?);
            socket_specs.push(format!("{}:{port}", vol.guest));
            socket_ports.push(port);
            socket_guests.push(guest);
            continue;
        }
        // A persistent overlay's backing is auto-managed under the compose file's directory,
        // keyed by service — settled only for a compose service's volumes (the primary's
        // included). An ad-hoc `-v` bind has no such anchor, so persist there is refused rather
        // than given a surprising home. A plain `:overlay` (tmpfs) works on either.
        if vol.overlay && vol.persist && vol.persist_backing.is_none() {
            bail!(
                "volume {}:{}: overlay,persist is only supported on compose services, not an \
                 ad-hoc `-v` bind — declare it in the service's compose `volumes:`",
                vol.host.display(),
                vol.guest
            );
        }
        if vol.disk {
            let device = crate::build::vd_name(disks.len());
            if !disk_devices.is_empty() {
                disk_devices.push(',');
            }
            disk_devices.push_str(&format!("/dev/{device}:{}", vol.guest));
            disks.push(crate::vmm::Disk::for_image(
                vol.host.clone(),
                vol.read_only,
            )?);
            continue;
        }
        let tag = format!("vol{i}");
        let mount_at = if vol.is_file {
            // virtio-fs shares a directory, so mount the single-file share at a hidden dir and
            // symlink the guest target to the file inside it.
            let base = vol
                .host
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| {
                    format!("single-file bind {}: bad file name", vol.host.display())
                })?;
            let mp = format!("/run/vk/filebind-{i}");
            file_bind_links.push((format!("{mp}/{base}"), vol.guest.clone()));
            mp
        } else {
            vol.guest.clone()
        };
        if !virtiofs.is_empty() {
            virtiofs.push(',');
        }
        virtiofs.push_str(&format!("{tag}:{mount_at}"));
        if vol.overlay {
            overlay_tags.push(tag.clone());
            if vol.persist {
                // The upper is a host-backed qcow2 disk (reset when the image or lower tree
                // changes), attached after vda like a disk volume — exactly a sibling's wiring.
                let id = primary_image_id
                    .as_deref()
                    .context("overlay,persist volume without a compose primary")?;
                let backing = crate::compose::ensure_persist_overlay_backing(vol, id)?;
                let device = crate::build::vd_name(disks.len());
                overlay_disk_pairs.push(format!("{tag}:/dev/{device}"));
                disks.push(crate::vmm::Disk::for_image(backing, false)?);
            }
        }
        // The single-file filesystem ignores id maps.
        let (uid_map, gid_map) = if vol.is_file {
            (Vec::new(), Vec::new())
        } else {
            bind_maps()
        };
        shares.push(crate::vmm::FsShare {
            tag,
            host_dir: vol.host.clone(),
            read_only: vol.read_only,
            // A single-file bind is served by a filesystem with no DAX path of its own.
            dax: if vol.is_file { None } else { dax },
            uid_map,
            gid_map,
            hidden_mode: 0,
            ignore: Default::default(),
            cache: vol.cache(),
        });
    }
    // `--atop`: record what this guest does from boot, exactly as a CI job's guest is
    // recorded. The archive directory rides its own share, kept out of VIRTKIT_VIRTIOFS
    // on purpose: the cmdline knob names the tag, and the agent mounts it before
    // anything else runs in the guest, so even the boot is covered.
    // Held for as long as the VM runs: the exclusive lock `vk atop`'s attach takes before it
    // records, so no attach can truncate this recording or start a second sampler beside it.
    // The lock, not the registry entry, is what closes that door — the entry is written after
    // the VMM starts, and an attach in the gap would find nothing to warn it off.
    let _atop_lock;
    let atop_log = match args.atop {
        None => None,
        Some(secs) => {
            let dir = work.join("atop");
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            let log = dir.join(vk_core::atop::LOG_NAME);
            // A fresh boot is a fresh recording: the guest appends, and a log left by a
            // previous run of this state dir would read as two boots run together.
            if let Err(e) = std::fs::remove_file(&log)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e).with_context(|| format!("removing stale {}", log.display()));
            }
            // Created here rather than left to the guest, so the lock below is held from
            // before the VM exists — the guest then appends to this same file.
            let held = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                // As the guest would have created it: the guest appends to this file, and
                // the share maps its writes onto this user.
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&log)
                .with_context(|| format!("creating {}", log.display()))?;
            // SAFETY: the fd is owned by `held`, which outlives the call; flock returns 0
            // or -1. The lock goes when this process does, which is when the VM does.
            use std::os::unix::io::AsRawFd as _;
            if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                bail!(
                    "{} is already being recorded — stop the `vk run` or `vk atop` that owns it",
                    log.display()
                );
            }
            _atop_lock = held;
            shares.push(crate::vmm::FsShare {
                tag: vk_core::atop::TAG.into(),
                host_dir: dir,
                read_only: false,
                // The atop archive is a write log the guest appends to, not a tree it reads;
                // a DAX window would map host pages nothing here reads back.
                dax: None,
                uid_map: Vec::new(),
                gid_map: Vec::new(),
                hidden_mode: 0,
                ignore: Default::default(),
                cache: crate::vmm::ShareCache::Auto,
            });
            push_knob(&mut cmdline, &vk_core::atop::cmdline_knob(secs));
            crate::quiet::note!(
                "virtkit: recording guest stats every {secs}s -> {} (`vk atop` to watch)",
                log.display()
            );
            Some(log)
        }
    };
    debug_assert_eq!(
        !shares.is_empty(),
        shares_directories(args, &primary_volumes),
        "shares_directories must predict the shares built here"
    );
    if !virtiofs.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS={virtiofs}"));
    }
    // Charged before the tag list is built: a share whose window will not fit must not be
    // named to the agent, which would mount it `dax=always` and be refused every boot.
    crate::vmm::apply_dax_budget(&mut shares, &mem);
    let dax_tags = dax_tags(&shares);
    if !dax_tags.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX={dax_tags}"));
    }
    // Tell the agent which shares use `dax=inode` and a file-size floor.
    let dax_inode_tags = dax_inode_tags(&shares);
    if !dax_inode_tags.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX_INODE={dax_inode_tags}"));
    }
    if !overlay_tags.is_empty() {
        cmdline.push_str(&format!(
            " VIRTKIT_VIRTIOFS_OVERLAY={}",
            overlay_tags.join(",")
        ));
    }
    if !overlay_disk_pairs.is_empty() {
        cmdline.push_str(&format!(
            " VIRTKIT_VIRTIOFS_OVERLAY_DISK={}",
            overlay_disk_pairs.join(",")
        ));
    }
    if !disk_devices.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_DISKS={disk_devices}"));
    }
    // In-guest symlinks, created by the agent after the mounts: explicit `--symlink`s plus one
    // per single-file bind (target -> the file inside its hidden single-file share mount). A
    // dangling source is skipped guest-side.
    let symlink_specs: Vec<String> = args
        .symlinks
        .iter()
        .chain(file_bind_links.iter())
        .map(|(src, dest)| format!("{src}:{dest}"))
        .collect();
    if !symlink_specs.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_SYMLINKS={}", symlink_specs.join(",")));
    }
    if !socket_specs.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_SOCKETS={}", socket_specs.join(",")));
    }

    // The user's kernel arguments end every boot shape's command line: the --primary
    // service's own, then --kernel-arg.
    crate::fullvm::push_kernel_args(&mut cmdline, &primary_kernel_args(args, primary_unit))?;

    // 3. boot
    let console = work.join(CONSOLE_LOG);
    let vmm = crate::vmm::selected();
    let addr = crate::vmm::exec_addr(&vsock, VSOCK_PORT);
    // `vk pause` and `vk resume` use this socket in the registered run's 0700 directory.
    let control = crate::vmm::vm_control_socket(work);
    crate::quiet::note!("virtkit: booting {} (cpus={cpus}, mem={mem})", vmm.name());
    static NESTED: std::sync::Once = std::sync::Once::new();
    NESTED.call_once(|| {
        if let Some(note) = crate::vmm::nested_host_note() {
            crate::quiet::note!("virtkit: {note}");
        }
    });
    // exec channel always; the switch NICs and the ssh-agent bridge only when set up above.
    let mut vsock_ports = vec![crate::vmm::VsockPort::exec(&vsock, VSOCK_PORT)];
    let nics = net_attach.map(|attach| attach.nics).unwrap_or_default();
    // Bridge each guest forwarder to its host-side `vk forward`.
    for port in &socket_ports {
        vsock_ports.push(crate::vmm::VsockPort::bridge(&vsock, *port));
    }
    if ssh.is_some() {
        vsock_ports.push(crate::vmm::VsockPort::bridge(&vsock, SSH_AGENT_VSOCK_PORT));
    }
    // --ssh, host→guest: an exec-style per-port listener libkrun keeps at
    // `<vsock.sock>_2222`, so the connect address is `vsock-auto://<vsock.sock>:2222`. It
    // stays after the exec channel, which the VMM takes to be the first listening port.
    if args.ssh {
        vsock_ports.push(crate::vmm::VsockPort::exec(&vsock, SSH_VSOCK_PORT));
    }
    // Control plane (guest→host): the primary dials CONTROL_PORT to reach the
    // service manager; only wired when there is one (compose services, or a `vk dev` boot).
    if manager.is_some() {
        vsock_ports.push(crate::vmm::VsockPort::bridge(
            &vsock,
            vk_core::fleetctl::CONTROL_PORT,
        ));
    }
    // Host-exec (guest->host): the guest's /run/vk/host.sock forwarder dials
    // HOST_EXEC_PORT, bridged to the `vk-agent serve` spawned below.
    if args.host_exec || service_exec {
        vsock_ports.push(crate::vmm::VsockPort::bridge(&vsock, HOST_EXEC_PORT));
    }
    // The VM's process name follows the boot target: a --primary compose service, a -f
    // Dockerfile stage (the target, or "build" for the default last stage), or the image ref.
    let unit_name = if let Some(name) = &args.primary {
        name.clone()
    } else if !args.dockerfiles.is_empty() {
        args.target.clone().unwrap_or_else(|| "build".to_string())
    } else {
        args.image
            .rsplit('/')
            .next()
            .unwrap_or(&args.image)
            .to_string()
    };
    // --disk: raw host images appended after any rootfs disk and `disk` volume (so vdb,
    // vdc, … — vda first under --ram, which seeds no rootfs disk), so the guest can
    // partition/mkfs/install into a disk image directly. Paths are canonicalized so a
    // relative --disk resolves against the caller's cwd like the rootfs media do.
    for (path, readonly) in &args.extra_disks {
        let abs = std::fs::canonicalize(path)
            .with_context(|| format!("--disk {}: cannot access", path.display()))?;
        disks.push(crate::vmm::Disk::raw(abs, *readonly));
    }
    let usb_selectors: Vec<String> = primary_idx
        .into_iter()
        .flat_map(|i| compose_units[i].usb.iter())
        .chain(&args.usb)
        .cloned()
        .collect();
    let usb = usb_devices(&usb_selectors)?;
    if boot_disk.is_none() && eff_kernel == KernelSource::Default {
        check_usb_kernel(&usb, &boot_kernel)?;
    }
    let identity = crate::units::system_identity(primary_unit.and_then(|u| u.smbios.as_ref()))?;
    let spec = crate::vmm::VmSpec {
        kernel: boot_kernel,
        cmdline,
        disks,
        initramfs,
        shares,
        vsock_ports,
        cpus,
        mem: mem.clone(),
        net: match &primary_tap {
            Some(tap) => crate::vmm::Net::Tap {
                tap: tap.tap.clone(),
                mac: tap.mac.clone(),
            },
            None => crate::vmm::Net::None,
        },
        nics,
        balloon: true,
        balloon_sizing: false,
        serial_log: console.clone(),
        console_serial: args.console_serial,
        pmu: args.pmu,
        nested,
        pass_fds: pass_fds
            .into_iter()
            .chain((disk_locks.iter().chain(&root_lock)).map(std::os::fd::AsRawFd::as_raw_fd))
            .collect(),
        chunk_dirs: Default::default(),
        chunk_fds: Vec::new(),
        proc_name: crate::vmm::resolve_proc_name(&unit_name),
        // A `vk run` session reboots in place on a guest reset (see keep()).
        reboot: true,
        numa: args.numa.clone(),
        guest_agent: None,
        rng: true,
        hyperv: false,
        vm_generation_id: None,
        system_uuid: identity.uuid,
        system_serial: identity.serial,
        uefi_vars: None,
        tpm_state: None,
        usb,
        serial_input: None,
        control: control.clone(),
        restore_from: None,
        boot_disk,
        bios: false,
        bios_cdroms: Vec::new(),
        bios_cdroms_kept: false,
        bios_nt5: false,
        display: None,
        cdroms: Vec::new(),
    };
    // Control server on the primary's per-port control socket — only the
    // primary's guest can reach it, so the control plane is scoped to this run —
    // and on the host-only socket beside it.
    if let Some(mgr) = &manager {
        let vsock = vsock.clone();
        let mgr = mgr.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::manager::control_server(&vsock, mgr).await {
                eprintln!("virtkit: control server exited: {e:#}");
            }
        });
    }

    // Report explicit `vk run --numa <node>`/`interleave` placement here; spawn_vmm only
    // announces placements it chooses, as the CI ledger does. Use `describe` because an
    // explicit interleave is not the auto path's "does not fit one node" fallback.
    if let crate::numa::Numa::Placed(placement) = &spec.numa {
        crate::quiet::enote!("virtkit: NUMA: {}", placement.describe());
    }
    let mut ch = match spawn_vmm(vmm.as_ref(), &spec, crate::prio::Prio::Normal) {
        Ok(ch) => ch,
        // The --net switch and the aux children (socket forwards) are already spawned; kill
        // them so a failed boot does not leak host-side children (a leaked `vk forward`
        // would, e.g., hold this binary's file busy for the next build).
        Err(e) => {
            if let Some(mgr) = &manager {
                mgr.stop_all();
            }
            for mut child in aux_children.drain(..).chain(switch.take()) {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(mgr) = &manager {
                mgr.finish_starts();
            }
            return Err(e);
        }
    };

    if spec.reboot {
        forward_hard_resets(&ch);
    }

    // Pre-declared so every post-VMM error site can route through teardown_run,
    // which needs these even when the ssh / host-exec steps have not run.
    let mut ssh_forward: Option<Child> = None;
    let mut host_exec_serve: Option<Child> = None;

    // Register pinned (`--state-dir`) runs so `vk list`/`vk stop` can find them by project.
    // Their stable exec socket and state-dir lock support attachment and liveness checks.
    // The guard stays alive through the function and removes the entry after a clean exit,
    // error unwind, or detached-child return.
    let _vm_registration = args.state_dir.as_ref().map(|_| {
        let label = registry_label(
            args.primary.as_deref(),
            &args.image,
            &args.dockerfiles,
            args.target.as_deref(),
        );
        // Capture what the root image was built from, so `vk list --stale` can later tell
        // whether the working tree drifted. Mirror `compose_build_units` (compose --primary)
        // and the `-f` build options exactly, so a recomputed key matches the stamped one.
        // `None` for an image boot (nothing built from a Dockerfile).
        let stale_recipe = dockerfile_ext4.as_ref().and_then(|root| {
            if let Some(idx) = primary_idx {
                if let crate::compose::Source::Build {
                    dockerfiles,
                    context,
                    build_contexts,
                    target,
                    args: unit_args,
                } = &compose_units[idx].source
                {
                    let mut build_args = args.build_args.clone();
                    build_args.extend(unit_args.iter().cloned());
                    return Some(crate::vms::StaleRecipe {
                        dockerfiles: dockerfiles.clone(),
                        contexts: vec![context.clone(); dockerfiles.len()],
                        build_contexts: build_contexts.clone(),
                        build_args,
                        target: target.clone(),
                        root_ext4: root.clone(),
                    });
                }
                None // a compose --primary that is an image: (no build → no drift)
            } else if !args.dockerfiles.is_empty() {
                Some(crate::vms::StaleRecipe {
                    dockerfiles: args.dockerfiles.clone(),
                    contexts: args.contexts.clone(),
                    build_contexts: args.build_contexts.clone(),
                    build_args: args.build_args.clone(),
                    target: args.target.clone(),
                    root_ext4: root.clone(),
                })
            } else {
                None
            }
        });
        let state_dir = registry_key(work);
        // The eager starts above already adopted their built entries; take those addresses
        // from the manager so what is filed names the image each service actually booted.
        if let Some(mgr) = &manager {
            mgr.refresh_service_images(&mut service_entries);
        }
        crate::vms::register(crate::vms::VmEntry {
            // Off the canonical state dir, so a run launched with a relative `--state-dir`
            // still names its recording to a `vk atop` reading from another directory.
            atop_log: atop_log
                .is_some()
                .then(|| state_dir.join("atop").join(vk_core::atop::LOG_NAME)),
            state_dir,
            project_dir: project_dir(args),
            pid: std::process::id(),
            pid_start_ticks: crate::vms::own_start_ticks(),
            label,
            exec_addr: format!("vsock-auto://{}:{VSOCK_PORT}", vsock.display()),
            ssh_addr: args
                .ssh
                .then(|| format!("vsock-auto://{}:{SSH_VSOCK_PORT}", vsock.display())),
            created_secs: crate::vms::unix_now(),
            vmm: Some(vmm.name().to_string()),
            vmm_pid: Some(ch.id()),
            cpus: Some(cpus),
            mem: Some(mem.clone()),
            nested: Some(nested),
            guest_ip: args.net.then_some(primary_ip),
            stale_recipe,
            services: service_entries,
            guest_agent: None,
            bundle: None,
            control: Some(crate::vmm::vm_control_socket(work)),
            created_by: Some(crate::version::own_version()),
        })
    });

    // The ProxyCommand splices ssh's stdio onto the guest's vsock ssh port, so
    // the hostname after `user@` is only a known_hosts label. The host key is
    // ephemeral (fresh per boot, reached over a private channel), hence the
    // relaxed checking options.
    if args.ssh_client {
        // The managed config replaces the standalone command printed for plain --ssh.
        // Provisioning resolved this state dir before boot. If it has since disappeared,
        // preserve the running VM and print the expected path.
        let config = crate::sshclient::Managed::new(work)
            .map_or_else(|_| work.join(crate::sshclient::CONFIG), |m| m.config());
        println!(
            "virtkit: ssh: vk ssh {} — or ssh -F {} {}",
            work.display(),
            config.display(),
            args.ssh_alias
        );
    } else if args.ssh {
        // vsock-auto: the ProxyCommand dials the VMM's per-port listener.
        let target = format!("vsock-auto://{}:{SSH_VSOCK_PORT}", vsock.display());
        let exe = match std::env::current_exe().context("locating the virtkit binary") {
            Ok(exe) => exe,
            Err(e) => {
                teardown_run(
                    &mut ch,
                    PowerOff::of(persistent, &addr, &control, run_vm(false, None)),
                    &manager,
                    &mut aux_children,
                    &mut switch,
                    &mut ssh_forward,
                    &mut host_exec_serve,
                );
                return Err(e);
            }
        };
        println!(
            "virtkit: ssh: ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o ProxyCommand=\"'{}' connect '{target}'\" {}@vk-run",
            exe.display(),
            args.ssh_user
        );
    }

    // Host side of the SSH-agent forward: the guest dials vsock port SSH_AGENT_VSOCK_PORT,
    // forwarded by libkrun to <vsock.sock>_<port>. `allow_pub` None splices the whole
    // agent through; Some(keys) runs a filtering proxy exposing only those keys.
    let ssh_forward_result = match &ssh {
        Some(s) => match &s.allow_pub {
            None => spawn_ssh_agent_forward(&vsock, &s.upstream, work).map(Some),
            Some(paths) => spawn_ssh_agent_proxy(&vsock, &s.upstream, paths, work).map(Some),
        },
        None => Ok(None),
    };
    match ssh_forward_result {
        Ok(fwd) => ssh_forward = fwd,
        Err(e) => {
            teardown_run(
                &mut ch,
                PowerOff::of(persistent, &addr, &control, run_vm(false, None)),
                &manager,
                &mut aux_children,
                &mut switch,
                &mut ssh_forward,
                &mut host_exec_serve,
            );
            return Err(e);
        }
    }
    let ssh_config = ssh.and_then(|s| s.guest_config);

    // Host side of the host-exec channel: a `vk-agent serve` on the bridged
    // per-port socket the guest's /run/vk/host.sock forwarder dials. cwd is the
    // --workdir (else our own), so a relative `exec --dir` resolves against the
    // shared tree; the wrapper (if any) enforces what may run.
    let served = if args.host_exec {
        Some(spawn_host_exec_serve(
            &vsock,
            agent,
            args,
            work,
            service_exec,
        ))
    } else if service_exec {
        Some(crate::hostexec::spawn_service_exec_serve_at(
            &vsock,
            work,
            agent,
            crate::hostexec::HostForms::EXEC,
            None,
        ))
    } else {
        None
    };
    if let Some(served) = served {
        match served {
            Ok(fwd) => host_exec_serve = Some(fwd),
            Err(e) => {
                teardown_run(
                    &mut ch,
                    PowerOff::of(persistent, &addr, &control, run_vm(false, None)),
                    &manager,
                    &mut aux_children,
                    &mut switch,
                    &mut ssh_forward,
                    &mut host_exec_serve,
                );
                return Err(e);
            }
        }
    }

    let (cmd_entrypoint, fallback_argv) = exec_channel_argv(
        eff_init,
        &image_entrypoint,
        args.image_command.then_some(&image_cmd[..]),
        primary.as_ref(),
    );
    // Include the SSH server in the readiness check when it is requested.
    let ssh_probe = args
        .ssh
        .then(|| crate::vmm::exec_addr(&vsock, SSH_VSOCK_PORT));
    // The signals heard since the services' starts (see `signalled`) end the run through
    // teardown.
    let stopping = CancellationToken::new();
    let power_off = std::cell::Cell::new(None);
    let up = std::cell::Cell::new(false);
    let interrupted = std::cell::Cell::new(false);
    let stopped_by = std::cell::Cell::new(None);
    let again = std::cell::Cell::new(None);
    let stop = async {
        let Stopped(signal) = signalled.await;
        interrupted.set(signal == libc::SIGINT && !crate::detach::is_child());
        stopped_by.set(Some(signal));
        crate::quiet::note!("virtkit: stopping ...");
        again.set(Some(end_on_ctrl_c(true)));
        stopping.cancel();
        // The teardown powers off a guest whose agent has yet to answer ([`run_vm`]).
        if !persistent || !up.get() {
            return;
        }
        // A paused guest would not answer the poweroff.
        crate::vmmctl::thaw(&control);
        // Power off while `run` still holds the command's session: the guest SIGKILLs a
        // command whose client goes away, where its shutdown sends SIGTERM first.
        let accepted = tokio::select! {
            accepted = crate::shutdown::ask_poweroff(&addr) => accepted,
            () = crate::shutdown::ended_now() => false,
        };
        if !accepted {
            power_off.set(Some(PowerOff::Ask(&addr, crate::shutdown::RunVm::Refused)));
            return;
        }
        let at = Instant::now();
        // The services power off alongside the primary; the teardown joins their stop.
        let services = manager.clone().and_then(|mgr| {
            std::thread::Builder::new()
                .spawn(move || mgr.stop_all())
                .ok()
        });
        power_off.set(Some(PowerOff::Accepted { at, services }));
        // `run` ends as the VMM exits; the teardown takes over if it has not by the grace.
        tokio::select! {
            () = tokio::time::sleep(crate::shutdown::STOP_GRACE) => {}
            () = crate::shutdown::ended_now() => {}
        }
    };
    let run = async {
        let result = drive(
            &mut ch,
            &addr,
            &control,
            ssh_probe.as_ref(),
            &console,
            args,
            ssh_config.as_deref(),
            &image_env,
            cmd_entrypoint,
            &image_workdir,
            &fallback_argv,
            &timings,
            &stopping,
            &up,
        )
        .await;
        if !stopping.is_cancelled() {
            return result;
        }
        // During shutdown, a lost session or signalled command can make `drive` fail.
        // Treat its result as the requested stop. Keep polling `stop` until the VMM exits
        // so the power-off request can receive its answer.
        while ch.try_wait().ok().flatten().is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    };
    let result = tokio::select! {
        r = run => r,
        () = stop => Ok(()),
    };
    // If the command exited on its own, `stop` never armed the shutdown handler and
    // `detach::interrupt` already replaced SIGINT's default action.
    let _again = again
        .into_inner()
        .or_else(|| orderly.then(|| end_on_ctrl_c(false)));
    // Fetch kills before power-off. Skip the bounded diagnostic after an explicit stop so an
    // unresponsive guest cannot delay teardown.
    if !stopping.is_cancelled()
        && let Some(line) = crate::oomkills::line(
            crate::oomkills::fetch(&addr, None).await.as_deref(),
            "raise --mem",
        )
    {
        eprintln!("virtkit: {line}");
    }
    teardown_run(
        &mut ch,
        power_off.into_inner().unwrap_or_else(|| {
            let was = run_vm(up.get(), stopped_by.get());
            PowerOff::of(persistent, &addr, &control, was)
        }),
        &manager,
        &mut aux_children,
        &mut switch,
        &mut ssh_forward,
        &mut host_exec_serve,
    );
    // Audit summary (`--audit-egress`): the switch is stopped, so its channel is complete. A
    // no-op when audit was off (no channel written). The guest phase — a `-f` build's own
    // `--build-audit-egress` summary already printed after the build, above.
    if let Some(summary) = crate::egress_report::contacts_summary(
        &work.join(AUDIT_LOG),
        "external domains contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
    if let Some(summary) = crate::egress_report::ip_contacts_summary(
        &work.join(AUDIT_LOG),
        "external IPs/ports contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
    timings.render();
    // Read after teardown: every guest and helper has been waited for, so their CPU is in
    // and the switch has published the last of what it carried.
    if let Some(usage) = meter.read() {
        crate::quiet::enote!(
            "{}",
            usage
                .with_network(crate::egress_report::read_net_bytes(&work.join(NET_BYTES)))
                .summary("run")
        );
    }
    // Preserve the exit status scripts expect from an unhandled Ctrl-C.
    if interrupted.get() {
        return Err(Stopped(libc::SIGINT).into());
    }
    result
}

/// Start the eager services `names` through `mgr`, each once those it depends on (`deps`)
/// have started ([`start_services`]). The starts run on threads of their own — a Windows
/// service's start waits for its provisioning, minutes — so that `stop`,
/// resolving meanwhile, stops the services rather than leaving them to its signal's default
/// action. `Ok` only once every start completed; a stop ends in its [`Stopped`] error, a
/// failed start in its own, without waiting for other starts. On error, call `Manager::stop_all`
/// then `Manager::finish_starts` to wait for pending starts. A second signal via `again`
/// skips the poweroff grace (up to three minutes for Windows), ends the VMs and exits.
/// With `cached`, a missing service image returns [`crate::build::NotBuilt`].
async fn start_eager<A: std::future::Future<Output = Stopped>>(
    mgr: &std::sync::Arc<crate::manager::Manager>,
    names: &[String],
    deps: &std::collections::HashMap<String, Vec<String>>,
    cached: bool,
    stop: impl std::future::Future<Output = Stopped>,
    again: impl FnOnce() -> A,
) -> Result<()> {
    let boot = std::sync::Arc::new(Boot::default());
    // Notify the caller after the first failure stops the services.
    let failed = std::sync::Arc::new(tokio::sync::Notify::new());
    let mut starts = crate::manager::on_thread({
        let (mgr, names, deps) = (mgr.clone(), names.to_vec(), deps.clone());
        let (boot, failed) = (boot.clone(), failed.clone());
        move || -> Result<()> {
            let started = start_services(
                &names,
                &deps,
                &boot,
                |name| mgr.start_streamed(name, None, cached),
                || {
                    mgr.stop_all();
                    failed.notify_one();
                },
            );
            started.map_err(start_failure)
        }
    });
    // Report failure while another start is still pulling a base image. Once all starts
    // finish, `starts` holds the error.
    let failure = async {
        failed.notified().await;
        let failure = boot.progress.lock().unwrap().failure.clone();
        match failure {
            Some(failure) => start_failure(failure),
            None => std::future::pending().await,
        }
    };
    // Biased: a stop that comes with the last start still reports the stop.
    let stopped = tokio::select! {
        biased;
        stopped = stop => stopped,
        started = &mut starts => return started.context("starting the services")?,
        failure = failure => return Err(failure),
    };
    crate::quiet::note!("virtkit: stopping ...");
    boot.stop();
    // Stopping the guest ends Windows provisioning. A cancelled build may still be pulling
    // an image, so the caller bounds the wait in `Manager::finish_starts`.
    let mut stop_all = tokio::task::spawn_blocking({
        let mgr = mgr.clone();
        move || mgr.stop_all()
    });
    let again = tokio::select! {
        _ = &mut stop_all => return Err(stopped.into()),
        again = again() => again,
    };
    eprintln!("virtkit: stopped again; ending the guests");
    crate::shutdown::end_now();
    // Not the starts: one may be pulling an image or building it.
    let _ = tokio::time::timeout(crate::shutdown::END_GRACE, stop_all).await;
    // A start under way may have booted its guest since, or be building in one.
    let _ = tokio::task::spawn_blocking(crate::shutdown::end_child_vms).await;
    exit_stopped(again.exit_code())
}

/// The error of the failed start `(service, message, not_built)` ([`BootProgress::failure`]).
fn start_failure((name, message, not_built): (String, String, bool)) -> anyhow::Error {
    let message = format!("booting service {name}: {message}");
    match not_built {
        true => crate::build::NotBuilt(message).into(),
        false => anyhow::anyhow!(message),
    }
}

/// Until dropped, let Ctrl-C cut short the shutdown grace (up to three minutes for a bundle).
/// Unless already `stopping` on request, warn on the first Ctrl-C so an interrupt meant for
/// a command that just exited cannot discard pending writes. Ignore the repeated SIGTERM from
/// `vk stop --force`. Use a separate task because teardown blocks its thread.
fn end_on_ctrl_c(stopping: bool) -> crate::task::AbortOnDrop<()> {
    // Heard from here on, not from the task's first poll.
    let again = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt());
    crate::task::AbortOnDrop(tokio::spawn(async move {
        let Ok(mut again) = again else {
            return;
        };
        if !stopping {
            if again.recv().await.is_none() {
                return;
            }
            eprintln!("virtkit: the guests are powering off; Ctrl-C again ends them now");
        }
        if again.recv().await.is_some() {
            eprintln!("virtkit: Ctrl-C; ending the guests");
            crate::shutdown::end_now();
        }
    }))
}

/// The primary's power-off state when [`teardown_run`] takes over.
enum PowerOff<'a> {
    /// Skip guest shutdown when all writable disks are disposable.
    Skip,
    /// The primary is thawed. Its agent address and state determine how to request poweroff.
    Ask(&'a SocketAddr, crate::shutdown::RunVm),
    /// Accepted at `at`: wait out the grace from then. `services` is the siblings' stop, begun
    /// alongside; without it, the teardown stops them itself.
    Accepted {
        at: Instant,
        services: Option<std::thread::JoinHandle<()>>,
    },
}

impl<'a> PowerOff<'a> {
    /// Prepare shutdown at `addr` according to the agent's state `was` for a persistent
    /// primary. Thaw it through `control` because a paused guest cannot answer.
    fn of(
        persistent: bool,
        addr: &'a SocketAddr,
        control: &Path,
        was: crate::shutdown::RunVm,
    ) -> Self {
        if !persistent {
            return Self::Skip;
        }
        crate::vmmctl::thaw(control);
        Self::Ask(addr, was)
    }
}

/// Only Ctrl-C shortens the wait before the agent first answers (`up`), since the user is
/// waiting. Allow the full grace for `vk stop` and boot timeouts. Only the agent may be down.
fn run_vm(up: bool, stopped_by: Option<i32>) -> crate::shutdown::RunVm {
    match !up && stopped_by == Some(libc::SIGINT) {
        true => crate::shutdown::RunVm::Booting,
        false => crate::shutdown::RunVm::Up,
    }
}

/// Tear down every host-side child a run spawned — the VMM, the service manager, the
/// --net switch and the aux children, and the ssh-agent / host-exec forwards.
/// Used on both a clean exit and any error after the VMM is live, so a failed run leaks no
/// children (a leaked `vk forward` would hold this binary's file busy for the next build).
///
/// Unless `primary` is [`PowerOff::Skip`], finish powering it off alongside the services.
/// Kill it if its grace expires.
fn teardown_run(
    ch: &mut Child,
    primary: PowerOff<'_>,
    manager: &Option<std::sync::Arc<crate::manager::Manager>>,
    aux_children: &mut Vec<Child>,
    switch: &mut Option<Child>,
    ssh_forward: &mut Option<Child>,
    host_exec_serve: &mut Option<Child>,
) {
    for mut f in ssh_forward.take().into_iter().chain(host_exec_serve.take()) {
        let _ = f.kill();
        let _ = f.wait();
    }
    let stop_services = || {
        if let Some(mgr) = manager {
            mgr.stop_all();
        }
    };
    match primary {
        PowerOff::Skip => {
            stop_services();
            crate::shutdown::cut_power(ch);
        }
        PowerOff::Ask(addr, was) => {
            std::thread::scope(|s| {
                let primary = std::thread::Builder::new()
                    .spawn_scoped(s, || crate::shutdown::power_off_run_vm(addr, ch, was));
                stop_services();
                // Without a thread, or if it panicked, the kill below ends the VM.
                let _ = primary.map(|p| p.join());
            });
            crate::shutdown::kill_and_reap(ch);
        }
        PowerOff::Accepted { at, services } => {
            // Join the service shutdown started during the stop. If absent or panicked, stop
            // the services here.
            if !services.is_some_and(|s| s.join().is_ok()) {
                stop_services();
            }
            crate::shutdown::wait_power_off(ch, at + crate::shutdown::STOP_GRACE);
            crate::shutdown::kill_and_reap(ch);
        }
    }
    for mut child in aux_children.drain(..) {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Some(child) = switch.take() {
        stop_switch(child);
    }
    if let Some(mgr) = manager {
        mgr.finish_starts();
    }
}

/// Let the switch drain the last guest upload and publish traffic totals ([`NET_BYTES`]).
/// Killing it with the other helpers can truncate a flow closing at guest exit and omit
/// its bytes from the reported total. Force-kill it if it exceeds [`SWITCH_STOP`].
pub fn stop_switch(mut child: Child) {
    // The supervisor may have reaped a failed switch before stopping the VMs. Its PID
    // can then be reused; unlike Child::kill, a raw signal does not check cached status.
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    if !crate::hostexec::wait_child_gone(&mut child, SWITCH_STOP) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Map each service `planned` boots to the `depends_on` services that boot too,
/// which [`start_services`] waits for.
fn start_deps(planned: &PlannedServices) -> std::collections::HashMap<String, Vec<String>> {
    let starting: std::collections::HashSet<&str> =
        planned.start.iter().map(String::as_str).collect();
    planned
        .units
        .iter()
        .filter(|(prov, _, _)| starting.contains(prov.name.as_str()))
        .map(|(prov, _, unit)| {
            let deps = unit
                .depends_on
                .iter()
                .filter(|d| starting.contains(d.as_str()))
                .cloned()
                .collect();
            (prov.name.clone(), deps)
        })
        .collect()
}

/// What the threads of [`start_services`] share; every change is announced on `changed`.
#[derive(Default)]
struct Boot {
    progress: std::sync::Mutex<BootProgress>,
    changed: std::sync::Condvar,
}

#[derive(Default)]
struct BootProgress {
    /// The services whose start succeeded.
    up: std::collections::HashSet<String>,
    /// First failed service, its error, and its [`vk_core::fleetctl::Reply::not_built`] flag.
    failure: Option<(String, String, bool)>,
    /// Set by [`Boot::stop`]: no further service starts.
    stopping: bool,
}

impl Boot {
    /// Let no further service start.
    fn stop(&self) {
        self.progress.lock().unwrap().stopping = true;
        self.changed.notify_all();
    }
}

/// Boot the services `names`, each once its dependencies (`deps`) have started;
/// services that do not depend on one another start in parallel, as compose does. All of
/// them start at once, so several Windows guests, each provisioning, take longer to start
/// than one. What a service waits for beyond its dependencies' start (their health, their
/// completion), `start` waits for. The first failure calls `stop_all` at once — a Windows
/// provisioning can take minutes — and is returned, with its service. Once a failure or
/// [`Boot::stop`], no further service starts.
fn start_services(
    names: &[String],
    deps: &std::collections::HashMap<String, Vec<String>>,
    boot: &Boot,
    start: impl Fn(&str) -> vk_core::fleetctl::Reply + Sync,
    stop_all: impl Fn() + Sync,
) -> std::result::Result<(), (String, String, bool)> {
    let (start, stop_all) = (&start, &stop_all);
    std::thread::scope(|scope| {
        for name in names {
            let needs = deps.get(name).map_or(&[][..], Vec::as_slice);
            scope.spawn(move || {
                {
                    let mut p = boot.progress.lock().unwrap();
                    loop {
                        if p.stopping || p.failure.is_some() {
                            return;
                        }
                        if needs.iter().all(|d| p.up.contains(d)) {
                            break;
                        }
                        p = boot.changed.wait(p).unwrap();
                    }
                }
                let reply = start(name);
                let mut p = boot.progress.lock().unwrap();
                if reply.ok {
                    crate::quiet::note!("virtkit: service {name}: {}", reply.message);
                    p.up.insert(name.clone());
                    boot.changed.notify_all();
                } else if p.failure.is_none() {
                    p.failure = Some((name.clone(), reply.message, reply.not_built));
                    boot.changed.notify_all();
                    drop(p);
                    stop_all();
                }
            });
        }
    });
    boot.progress
        .lock()
        .unwrap()
        .failure
        .take()
        .map_or(Ok(()), Err)
}

/// Every declared compose unit, materialized and addressed, plus which ones
/// boot eagerly and what the switch must serve for them.
struct PlannedServices {
    /// (provisioned service, runtime dir, compose unit) for the manager — the `--primary`
    /// primary excluded (it boots as the run VM, not as a sibling). The compose unit rides
    /// along so the manager can build a profiled-down service on demand.
    units: Vec<(crate::units::Provisioned, PathBuf, crate::compose::Unit)>,
    /// names to boot eagerly: the profile-enabled set, or the primary's
    /// dependency closure
    start: Vec<String>,
    /// per-NIC switch sockets, available while units are down for on-demand LAN joins; each is
    /// paired with its assigned address and sibling VM id to enforce source ownership
    listen: Vec<(PathBuf, std::net::Ipv4Addr, u32)>,
    /// alias -> ip for the gateway resolver
    hosts: Vec<(String, String)>,
    /// per-sibling DHCP reservations (mac, ip): a sibling's deterministic MAC ->
    /// its run-assigned IP, so an image-init sibling that DHCPs eth0 lands on the
    /// address the resolver advertises for its name
    reservations: Vec<(String, String)>,
    /// the switch addresses of tap siblings, leased without a router or resolver
    /// ([`crate::switch::Spawn::unrouted`])
    unrouted: Vec<std::net::Ipv4Addr>,
    /// Addresses for the primary VM's NICs after eth0, in interface order. Allocated here
    /// because they come from the same LAN-wide region as the siblings' and must not
    /// collide with them; consumed by the primary boot, not by the manager.
    primary_extra_ips: Vec<std::net::Ipv4Addr>,
}

/// The units in `order` a `--compose` selection materializes up front: the primary plus the
/// eager start set (`on`), and every `image:` service. Used by `vk build --compose` (which
/// exports each selected unit, image services included). The `vk run` path
/// ([`build_compose_images`]) reuses this but skips non-primary `image:` services — those
/// resolve through the shared image cache (`image::resolve_ref`) rather than a build.
fn eager_build_selection(
    units: &[crate::compose::Unit],
    order: &[usize],
    primary_idx: Option<usize>,
    on: &[bool],
) -> Vec<usize> {
    order
        .iter()
        .copied()
        .filter(|&i| {
            Some(i) == primary_idx
                || on[i]
                || matches!(units[i].source, crate::compose::Source::Image(_))
        })
        .collect()
}

/// Give every unit without an `x-virtkit.reclaim` of its own the run's `--reclaim` policy
/// (`None` leaves them to the boot-time default, `auto`).
fn default_reclaim(units: &mut [crate::compose::Unit], policy: Option<vk_core::reclaim::Policy>) {
    for unit in units {
        unit.reclaim = unit.reclaim.or(policy);
    }
}

/// Give every unit without an `x-virtkit.dax` of its own the run's `--dax` policy
/// (`None` leaves them to the boot-time default).
fn default_dax(units: &mut [crate::compose::Unit], policy: Option<crate::vmm::Dax>) {
    for unit in units {
        unit.dax = unit.dax.or(policy);
    }
}

/// Prefer the guest's `x-virtkit.dax`, then the run's `--dax` / `[executor.vm] dax`, then the
/// default window.
pub fn effective_dax(
    declared: Option<crate::vmm::Dax>,
    fallback: Option<crate::vmm::Dax>,
) -> crate::vmm::Dax {
    declared.or(fallback).unwrap_or(crate::vmm::DAX_DEFAULT)
}

/// What each guest directory share is served with: its DAX window and file-size floor;
/// `None` for no window.
pub fn dax_share(
    declared: Option<crate::vmm::Dax>,
    fallback: Option<crate::vmm::Dax>,
) -> Option<crate::vmm::DaxShare> {
    effective_dax(declared, fallback).share()
}

/// The `VIRTKIT_VIRTIOFS_DAX` value for these shares: the tags that got a window, which is
/// what tells the agent to mount them through it. Empty when none did.
pub fn dax_tags(shares: &[crate::vmm::FsShare]) -> String {
    shares
        .iter()
        .filter(|s| s.dax.is_some())
        .map(|s| s.tag.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// The `VIRTKIT_VIRTIOFS_DAX_INODE` value: the subset of [`dax_tags`] whose window serves
/// only files above a size floor, which the agent mounts `dax=inode` rather than `always`.
pub fn dax_inode_tags(shares: &[crate::vmm::FsShare]) -> String {
    shares
        .iter()
        .filter(|s| s.dax.is_some_and(|d| d.inode_min.is_some()))
        .map(|s| s.tag.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// Prefer the guest's `x-virtkit.reclaim`, then the run's `--reclaim` / `[executor.vm] reclaim`,
/// then `auto`.
pub fn effective_reclaim(
    declared: Option<vk_core::reclaim::Policy>,
    fallback: Option<vk_core::reclaim::Policy>,
) -> vk_core::reclaim::Policy {
    declared
        .or(fallback)
        .unwrap_or(vk_core::reclaim::Policy::Auto)
}

/// The cmdline fragment for a guest's idle page-cache trimming under `policy`, its floor sized
/// against the guest RAM `mem` (`<n>G`, `<n>M` or MiB). Empty when the policy is `off`.
pub fn reclaim_cmdline(policy: vk_core::reclaim::Policy, mem: &str) -> Result<String> {
    let mem_mib = parse_mem_mib(mem).with_context(|| format!("invalid guest RAM {mem:?}"))?;
    Ok(vk_core::reclaim::cmdline_knob(policy, mem_mib))
}

/// Append a knob, dropping a `psi=1` the cmdline already carries. Both the atop knob and the
/// reclaim knob ask the kernel for pressure stall information, and a guest that records and
/// trims wants it asked for once — a repeated parameter is harmless to the kernel and
/// confusing in `vk logs`.
pub fn push_knob(cmdline: &mut String, knob: &str) {
    if cmdline.contains(" psi=1") {
        cmdline.push_str(&knob.replace(" psi=1", ""));
    } else {
        cmdline.push_str(knob);
    }
}

/// Resolve a `--primary` service name to its index in `units`, erroring with the list of
/// declared services when it isn't found — so the build and run paths report the same message.
fn resolve_primary(units: &[crate::compose::Unit], name: &str) -> Result<usize> {
    let idx = units.iter().position(|u| u.name == name).ok_or_else(|| {
        anyhow::anyhow!(
            "--primary {name:?}: no such compose service (declared: {})",
            units
                .iter()
                .map(|u| u.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    if let crate::compose::Source::Bundle { .. } = units[idx].source {
        bail!("--primary {name:?}: a bundle's service boots as a sibling only");
    }
    Ok(idx)
}

/// Apply `--service-cpus`, `--service-mem`, and `--service-nics` to the loaded units'
/// `x-virtkit` declarations. Reject an unknown name with the declared service set, as
/// `--primary` does.
fn apply_service_overrides(
    units: &mut [crate::compose::Unit],
    cpus: &[(String, u32)],
    mem: &[(String, String)],
    nics: &[(String, u32)],
) -> Result<()> {
    let find = |units: &[crate::compose::Unit], flag: &str, name: &str| -> Result<usize> {
        units.iter().position(|u| u.name == name).with_context(|| {
            format!(
                "{flag} {name:?}: no such compose service (declared: {})",
                units
                    .iter()
                    .map(|u| u.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    };
    for (name, n) in cpus {
        let i = find(units, "--service-cpus", name)?;
        units[i].cpus = Some(*n);
    }
    for (name, m) in mem {
        let i = find(units, "--service-mem", name)?;
        units[i].mem = Some(m.clone());
    }
    for (name, n) in nics {
        let i = find(units, "--service-nics", name)?;
        if *n != 1 && matches!(units[i].source, crate::compose::Source::Bundle { .. }) {
            bail!("--service-nics {name}={n}: a bundle's service has one NIC");
        }
        units[i].nics = *n;
    }
    Ok(())
}

/// The compose service indices `vk build --compose` builds: exactly the set `vk run --compose`
/// would boot for the same `--profile` / `--primary` selection — the enabled set (profiled-down
/// services excluded) or, with `--primary`, that service plus its dependency closure — and every
/// `image:` service. Computed the same way as [`build_compose_images`], so a `--compose` build
/// warms precisely what a boot needs and leaves a profiled-down `build:` service for its first
/// on-demand `vk service up`. Name a service's profile with `--profile` to build it anyway.
pub fn compose_build_selection(
    units: &[crate::compose::Unit],
    profiles: &[String],
    primary: Option<&str>,
) -> Result<Vec<usize>> {
    let primary_idx = match primary {
        Some(name) => Some(resolve_primary(units, name)?),
        None => None,
    };
    let order = crate::compose::boot_order(units)?;
    let on = match primary_idx {
        Some(idx) => crate::compose::dependency_closure(units, idx),
        None => crate::compose::enabled(units, profiles),
    };
    Ok(eager_build_selection(units, &order, primary_idx, &on))
}

/// Materialize the `--primary` primary up front, exported to the run's bootable `root.qcow2`
/// (it boots as the run VM, not a sibling). Sibling services are NOT built here: an `image:`
/// sibling resolves through the shared image cache (`image::resolve_ref`) in `plan_services`,
/// and a `build:` sibling materializes into the shared build tier on its first start (the
/// manager, via `ensure_unit_build_sync`) — so both dedup across runs and runners. Returns
/// the primary's [`Built`](crate::build::Built) config keyed by its name (empty for a
/// compose-up run, which has no primary).
fn build_compose_images(
    args: &RunArgs,
    work: &Path,
    kernel: &Path,
    agent: &Path,
    units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
) -> Result<std::collections::HashMap<String, crate::build::Built>> {
    let Some(primary_idx) = primary_idx else {
        return Ok(std::collections::HashMap::new());
    };
    // Only the primary is selected; its target exports to root.qcow2.
    let out_of =
        |_unit: &crate::compose::Unit| -> Option<PathBuf> { Some(work.join("root.qcow2")) };
    let units_to_build = compose_build_units(&args.build_args, units, &[primary_idx], out_of);
    let opts = service_build_options(args, kernel, agent);
    crate::build::build_units(units_to_build, &opts)
}

/// Provision EVERY declared unit — address it, give it a runtime dir, resolve its clean
/// image, and merge its config — so the manager can start any of them later; only `start`
/// boots eagerly. An `image:` sibling resolves through the shared image cache
/// (`image::resolve_ref`, the same digest-keyed cache the CI job + services use) and carries
/// its real config. A `build:` sibling addresses its shared build-tier ext4 (a pure function
/// of the stage fingerprint) but is not built yet — it gets the compose overrides alone as a
/// placeholder until the manager builds it on demand at first start and adopts the entry it
/// built, with that image's config. `primary_ip` names the run VM in the resolver;
/// compose up has no primary.
fn plan_services(
    args: &RunArgs,
    cfg: &crate::config::Config,
    state_dir: &Path,
    work: &Path,
    units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
    primary_ip: Option<std::net::Ipv4Addr>,
) -> Result<PlannedServices> {
    let mut planned = PlannedServices {
        units: Vec::new(),
        start: Vec::new(),
        listen: Vec::new(),
        hosts: Vec::new(),
        reservations: Vec::new(),
        unrouted: Vec::new(),
        primary_extra_ips: Vec::new(),
    };
    let (gw, prefix, _) = crate::net::switch_addrs(RUN_SUBNET)?;
    let primary_nics = effective_nics(args.nics, units, primary_idx);
    // Every NIC is a port on the run's switch, so there is nothing to attach one to without
    // the LAN. Refuse here rather than booting a guest whose extra interfaces silently never
    // appear. (`--compose` turns the LAN on by itself, so only a bare `vk run` can hit this.)
    if primary_nics > 1 && !args.net {
        bail!("--nics {primary_nics} needs the run LAN: pass --net (or --compose)");
    }
    if primary_nics > crate::units::MAX_NICS {
        bail!(
            "--nics {primary_nics} exceeds the maximum of {}",
            crate::units::MAX_NICS
        );
    }
    if args.compose.is_none() {
        // No fleet, so no service slots: the primary's extra NICs take the region's first
        // addresses.
        planned.primary_extra_ips = crate::units::ExtraNics::after_slots(0).take(
            gw,
            prefix,
            primary_nics.saturating_sub(1),
        )?;
        return Ok(planned);
    }
    let order = crate::compose::boot_order(units)?;
    // A --primary primary starts only its dependencies (compose-run semantics);
    // otherwise the profile-enabled set boots.
    let on = enabled_siblings(units, primary_idx, &args.profiles);
    // Site each sibling (its runtime dir + address slot), excluding the primary (it boots as
    // the run VM, not a sibling). Kept in boot order so the eager `start` list and slot/IP
    // assignment stay stable.
    struct Sited {
        unit: usize,
        dir: PathBuf,
        slot: u32,
    }
    let mut sited = Vec::new();
    let mut slot = 0u32;
    for &i in &order {
        if Some(i) == primary_idx {
            continue;
        }
        let unit = &units[i];
        let dir = work.join(format!("svc-{}", unit.name));
        // The switch binds each service's vsock socket under this dir at startup, and the
        // boot writes the overlay/console here — so it must exist before either runs.
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        sited.push(Sited { unit: i, dir, slot });
        slot += 1;
    }

    // One allocator for every extra NIC on this LAN, started past the service slots so the
    // static addresses the slots own stay untouched. The primary draws first, so `--nics`
    // gives it the same addresses whatever the fleet around it declares.
    let mut extra = crate::units::ExtraNics::after_slots(slot);
    planned.primary_extra_ips = extra.take(gw, prefix, primary_nics.saturating_sub(1))?;

    // Resolve + address each service through the shared provisioning path (the same one the
    // CI executor uses for its `image:` services), then derive the switch's per-unit listen
    // socket, resolver aliases and DHCP reservation from it.
    //
    // Extra NIC addresses come from one LAN-wide allocator started past the service slots,
    // so no two guests — nor the primary, which draws from the same one — can be handed the
    // same address, and every service's eth0 keeps the address its slot alone decides.
    for s in sited {
        let mut unit = units[s.unit].clone();
        if let Some(from) = &args.from_snapshot {
            use_snapshot(&mut unit, from);
        }
        let unit = &unit;
        let extra_ips = extra.take(gw, prefix, unit.nics.saturating_sub(1))?;
        let prov = crate::units::provision(
            cfg,
            state_dir,
            &args.build_args,
            unit,
            crate::units::Siting {
                gateway: gw,
                prefix,
                slot: s.slot,
                extra_ips,
            },
        )?;
        let ip = prov.addr.to_string();
        // Sibling slots start above `PRIMARY_VM`; all NICs of a sibling reuse its slot id.
        let vm = PRIMARY_VM + 1 + s.slot;
        planned.listen.push((
            s.dir.join(format!("vsock.sock_{NET_VSOCK_PORT}")),
            prov.addr,
            vm,
        ));
        planned
            .hosts
            .push((unit.name.to_ascii_lowercase(), ip.clone()));
        if unit.hostname != unit.name {
            planned
                .hosts
                .push((unit.hostname.to_ascii_lowercase(), ip.clone()));
        }
        // Reserve this sibling's deterministic MAC (== the one boot_unit puts on the
        // cmdline) to its IP, so a DHCPing image-init sibling gets its advertised IP.
        planned
            .reservations
            .push((crate::units::mac_for_ip(prov.addr), ip.clone()));
        // Each NIC after eth0 is its own switch port: its own socket under the service's
        // dir, bound to its own address, with the same per-MAC reservation as eth0. Only
        // eth0 is named in the resolver — a service name resolves to one address.
        for (i, extra) in prov.extra_ips.iter().enumerate() {
            let port = NET_VSOCK_PORT + i as u32 + 1;
            planned
                .listen
                .push((s.dir.join(format!("vsock.sock_{port}")), *extra, vm));
            planned
                .reservations
                .push((crate::units::mac_for_ip(*extra), extra.to_string()));
        }
        let starts = on[s.unit];
        let name = prov.name.clone();
        planned.units.push((prov, s.dir, unit.clone()));
        if starts {
            planned.start.push(name);
        }
    }
    push_primary_hosts(&mut planned.hosts, units, primary_idx, primary_ip);
    Ok(planned)
}

/// Refuse what is wrong with a run's taps before anything boots: one the CI executor uses, a
/// static address inside the switch LAN of a guest that also has switch ports (siblings
/// always do, the primary with `--net`), and a primary tap a VMM cannot attach. A sibling's
/// tap is probed when it starts ([`crate::units::boot_unit`]), since it may never start.
/// The unit at `primary_idx` is the primary, whose tap `primary` already settles.
pub fn check_taps(
    cfg: &crate::config::Config,
    primary: Option<&crate::net::TapNet>,
    primary_on_switch: bool,
    units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
) -> Result<()> {
    let siblings = units
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != primary_idx)
        .filter_map(|(_, u)| u.tap.as_ref().map(|t| (t, true)));
    for (tap, on_switch) in primary
        .map(|t| (t, primary_on_switch))
        .into_iter()
        .chain(siblings)
    {
        crate::net::refuse_runner_tap(&cfg.net, &tap.tap)?;
        if on_switch {
            tap.refuse_switch_overlap(RUN_SUBNET)
                .with_context(|| format!("tap {}", tap.tap))?;
        }
    }
    if let Some(tap) = primary {
        crate::net::probe_tap(&tap.tap)?;
    }
    Ok(())
}

/// Plan the run's tap siblings: refuse two guests of this run on one tap (a tap carries one
/// NIC, and the second VMM's open fails with EBUSY, leaving that guest's eth0 dead), give each
/// the LAN's names minus its own for its hosts file (its resolver is the tap LAN's, which does
/// not know them), and lease its switch ports without a route. A tap held by another run is
/// caught by [`crate::net::probe_tap`] at start.
fn plan_taps(
    planned: &mut PlannedServices,
    primary_tap: Option<&crate::net::TapNet>,
) -> Result<()> {
    let mut claimed: Vec<(&str, String)> = primary_tap
        .map(|t| (t.tap.as_str(), "the primary".to_string()))
        .into_iter()
        .collect();
    for (prov, _, _) in &planned.units {
        let Some(tap) = &prov.tap else { continue };
        if let Some((_, owner)) = claimed.iter().find(|(name, _)| *name == tap.tap) {
            bail!(
                "tap {} is claimed by both {owner} and service {}",
                tap.tap,
                prov.name
            );
        }
        claimed.push((&tap.tap, format!("service {}", prov.name)));
    }
    let hosts = planned.hosts.clone();
    for (prov, _, _) in &mut planned.units {
        if prov.tap.is_some() {
            let own = prov.addr.to_string();
            prov.tap_hosts = hosts.iter().filter(|(_, ip)| *ip != own).cloned().collect();
            planned.unrouted.push(prov.addr);
            planned.unrouted.extend_from_slice(&prov.extra_ips);
        }
    }
    Ok(())
}

/// Start the Windows unit `unit` from its snapshot in the fleet snapshot `from`
/// (`--from-snapshot`), if it has one there. A machine boots as it was left.
fn use_snapshot(unit: &mut crate::compose::Unit, from: &Path) {
    if let crate::compose::Source::Bundle {
        dir,
        snapshot,
        machine: false,
        ..
    } = &mut unit.source
        && let Some(bundle) = crate::snapshot::service_snapshot(from, &unit.name)
    {
        *dir = bundle;
        *snapshot = true;
    }
}

/// Which `units` a run boots beside its primary: a `--primary` service's dependencies, else
/// those the `profiles` enable.
fn enabled_siblings(
    units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
    profiles: &[String],
) -> Vec<bool> {
    match primary_idx {
        Some(idx) => crate::compose::dependency_closure(units, idx),
        None => crate::compose::enabled(units, profiles),
    }
}

/// Refuse, before any build, a named volume the run's services and `--primary` could not mount,
/// or a bundle service that could not start ([`crate::bundle::service::check`]). `state`: the run's
/// state dir, if it outlives the run.
pub fn check_services(
    units: &[crate::compose::Unit],
    primary: Option<&str>,
    profiles: &[String],
    state: Option<&Path>,
) -> Result<()> {
    let primary_idx = primary
        .map(|name| resolve_primary(units, name))
        .transpose()?;
    let mut on = enabled_siblings(units, primary_idx, profiles);
    if let Some(idx) = primary_idx {
        on[idx] = true;
    }
    for (unit, _) in units.iter().zip(&on).filter(|(_, on)| **on) {
        crate::bundle::service::check(unit, state)?;
    }
    crate::bundle::service::check_listens(
        units.iter().zip(&on).filter(|(_, on)| **on).map(|(u, _)| u),
    )?;
    crate::compose::check_named_volumes(units, &on)
}

/// Append resolver entries for the run VM, which boots outside the sibling loop.
/// A `--primary` service uses its service name and hostname; other primaries use their
/// boot hostname. Compose up has no primary IP and adds no entries.
fn push_primary_hosts(
    hosts: &mut Vec<(String, String)>,
    units: &[crate::compose::Unit],
    primary_idx: Option<usize>,
    ip: Option<std::net::Ipv4Addr>,
) {
    let Some(ip) = ip else { return };
    let names = match primary_idx {
        Some(i) => vec![units[i].name.as_str(), units[i].hostname.as_str()],
        None => vec![PRIMARY_HOSTNAME],
    };
    let primary = crate::units::unclaimed_hosts(&names, hosts, ip);
    hosts.extend(primary);
}

/// Anchor persistent backings in the run's own state directory, normally outside
/// the workspace. `vk dev` supplies `--state-dir`, and named runs get one too.
/// A later run cannot find per-pid scratch or the state directory `vk` chose for
/// a detached compose up ([`RunArgs::project_data`]). Leave the anchor unset in
/// those cases to reuse `.virtkit/` beside the compose file.
fn compose_builtins(args: &RunArgs, work: &Path) -> Result<crate::compose::Builtins> {
    let mut builtins = crate::compose::Builtins::resolve(args.workspace.as_deref(), Some(work))?;
    // A pinned `work` is `--state-dir` made absolute: the durable anchor.
    if args.state_dir.is_some() && !args.project_data {
        builtins.persist_anchor = Some(work.to_path_buf());
    }
    Ok(builtins)
}

/// The services of a run's compose file, none without one, writing the snapshot
/// [`RunArgs::compose_snapshot`] asks for from the text loaded.
fn load_compose(args: &RunArgs, work: &Path) -> Result<Vec<crate::compose::Unit>> {
    let Some(p) = &args.compose else {
        return Ok(Vec::new());
    };
    // Supply run-specific `${VK_*}` values without storing host paths in the compose file.
    let (units, text) = crate::compose::load_text(p, Some(&compose_builtins(args, work)?))?;
    if let Some(snapshot) = &args.compose_snapshot {
        crate::devstate::write_compose_snapshot(snapshot, &text)?;
    }
    Ok(units)
}

/// `vk run --compose` with no primary — compose up: boot the enabled services
/// on the run LAN and hold until ctrl-c; everything dies with this process.
async fn compose_up(
    args: &RunArgs,
    cfg: &crate::config::Config,
    state_dir: &Path,
    work: &Path,
    agent: &Path,
    kernel: &Path,
) -> Result<()> {
    let compose = args
        .compose
        .as_ref()
        .expect("compose_up requires --compose");
    ensure!(
        args.tap.is_none(),
        "--tap sets the primary's eth0, and a services-only compose run boots none"
    );
    let mut units = crate::compose::load(compose, Some(&compose_builtins(args, work)?))?;
    if units.is_empty() {
        bail!("{} declares no services", compose.display());
    }
    check_services(&units, None, &args.profiles, args.state_dir.as_deref())?;
    if units.iter().any(|u| u.tap.is_some()) {
        check_tap_bypass(args)?;
    }
    check_taps(cfg, None, false, &units, None)?;
    apply_service_overrides(
        &mut units,
        &args.service_cpus,
        &args.service_mem,
        &args.service_nics,
    )?;
    default_reclaim(&mut units, args.reclaim);
    default_dax(&mut units, args.dax);
    // What the fleet costs the host while it is up (see `usage`). Opened before
    // `plan_services`, which builds nothing but does resolve and materialize every `image:`
    // service — work that falls inside the window in the run above, so metering it here too
    // keeps the two call sites reporting the same span. As there, a `build:` service the
    // shared tier is missing builds when it is started, inside this window, which withholds
    // both lines rather than crossing them.
    let meter = crate::usage::Meter::start();

    // compose-up has no primary — every unit is a sibling, so there is nothing to build up
    // front here (siblings resolve/build via plan_services + the manager).
    let mut planned = plan_services(args, cfg, state_dir, work, &units, None, None)?;
    plan_taps(&mut planned, None)?;
    let start_deps = start_deps(&planned);

    // The run answers Ctrl-C by powering its services off, so their VMMs and switch must not
    // take the same SIGINT and die first.
    crate::spawn::isolate_helpers();
    // The switch binds every unit's socket; no VM ever dials the base socket
    // (there is no primary), it is just the switch's canonical listen path.
    let vsock = work.join("vsock.sock");
    // The run's allowlist binds every service, as it binds a primary's siblings.
    let egress = switch_egress(args)?;
    let (switch, _attach) = spawn_vm_switch(
        &vsock,
        work,
        NET_VSOCK_PORT,
        egress.allow_ip,
        egress.allow_name,
        &planned.listen,
        // compose up has no primary VM, so no primary NICs to attach.
        &[],
        &planned.hosts,
        &planned.reservations,
        &planned.unrouted,
        None,
        args.audit_egress.then(|| work.join(AUDIT_LOG)),
        Some(work.join(NET_BYTES)),
        None,
        egress.restrict,
        None,
        None,
        egress.file,
        crate::prio::Prio::Normal,
    )
    .await?;

    let (gw, prefix, _) = crate::net::switch_addrs(RUN_SUBNET)?;
    let services = service_entries(args, &planned);
    let mgr = std::sync::Arc::new(crate::manager::Manager::new(
        kernel.to_path_buf(),
        NET_VSOCK_PORT,
        gw,
        agent.to_path_buf(),
        manager_build_opts(args, kernel, agent),
        crate::manager::ManagerDirs {
            cache: state_dir.to_path_buf(),
            // A pinned run files an entry, as one with a primary does.
            run: args.state_dir.as_ref().map(|_| registry_key(work)),
            dev_state: None,
        },
        cfg.image_cache_idle(),
        Duration::from_secs(args.boot_timeout_secs),
        planned.units,
    ));
    // With no primary guest, `vk start|stop|restart NAME/SERVICE` needs only the host
    // control socket. Drop the server before each `stop_all` to stop accepting requests
    // during teardown.
    let control = match crate::manager::host_control_server(&vsock, mgr.clone()) {
        Ok(serve) => crate::task::AbortOnDrop(tokio::spawn(async move {
            if let Err(e) = serve.await {
                eprintln!("virtkit: control server exited: {e:#}");
            }
        })),
        Err(e) => {
            stop_switch(switch);
            return Err(e);
        }
    };
    // Ctrl-C normally ends a services-only run, so always route it through `stop_all`.
    // Foreground `build_and_boot` runs do this only for persistent disks.
    // The output only once: still closed, it would end the second wait at once.
    let signals = |watch_output: bool| async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => Stopped(libc::SIGINT),
            _ = crate::shutdown::terminate_signal() => Stopped(libc::SIGTERM),
            _ = crate::shutdown::output_closed_if(watch_output) => Stopped(libc::SIGPIPE),
        }
    };
    let stop = signals(true);
    tokio::pin!(stop);
    if let Err(e) = start_eager(
        &mgr,
        &planned.start,
        &start_deps,
        args.require_cached,
        stop.as_mut(),
        || signals(false),
    )
    .await
    {
        let _again = end_on_ctrl_c(stop_code(&e).is_some());
        drop(control);
        mgr.stop_all();
        stop_switch(switch);
        mgr.finish_starts();
        return Err(e);
    }
    crate::quiet::note!(
        "virtkit: compose up on {gw}/{prefix}; {} of {} service(s) started — ctrl-c stops everything",
        planned.start.len(),
        mgr.declared(),
    );
    // Register the pinned project for listing and lifecycle commands. Only its services
    // have guests.
    let _registration = args.state_dir.as_ref().map(|_| {
        let mut services = services;
        mgr.refresh_service_images(&mut services);
        crate::vms::register(crate::vms::VmEntry {
            state_dir: registry_key(work),
            project_dir: project_dir(args),
            pid: std::process::id(),
            pid_start_ticks: crate::vms::own_start_ticks(),
            label: compose_label(compose),
            exec_addr: String::new(),
            ssh_addr: None,
            atop_log: None,
            created_secs: crate::vms::unix_now(),
            vmm: None,
            vmm_pid: None,
            cpus: None,
            mem: None,
            nested: None,
            guest_ip: None,
            stale_recipe: None,
            services,
            guest_agent: None,
            bundle: None,
            control: None,
            created_by: Some(crate::version::own_version()),
        })
    });
    publish_remembered(args);
    // Every service booted; for a `--detach` run, daemonize now so the terminal is freed
    // while the services keep running (a no-op unless this is the forked child).
    if args.detach
        && let Err(e) = crate::detach::signal_ready(args.detach_log.as_deref())
    {
        drop(control);
        mgr.stop_all();
        stop_switch(switch);
        mgr.finish_starts();
        return Err(e);
    }
    stop.await;
    crate::quiet::note!("virtkit: stopping ...");
    let _again = end_on_ctrl_c(true);
    drop(control);
    mgr.stop_all();
    stop_switch(switch);
    mgr.finish_starts();
    if let Some(summary) = crate::egress_report::contacts_summary(
        &work.join(AUDIT_LOG),
        "external domains contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
    if let Some(summary) = crate::egress_report::ip_contacts_summary(
        &work.join(AUDIT_LOG),
        "external IPs/ports contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
    // Read after stop_all: every service VM has been waited for, so their CPU is in.
    if let Some(usage) = meter.read() {
        crate::quiet::enote!(
            "{}",
            usage
                .with_network(crate::egress_report::read_net_bytes(&work.join(NET_BYTES)))
                .summary("run")
        );
    }
    Ok(())
}

/// Whether the guest's writes to `volume` are on a disk that outlives it.
fn keeps_disk(volume: &crate::compose::Volume) -> bool {
    (volume.disk && !volume.read_only) || volume.persist
}

/// Whether the service `unit` has a disk that outlives its guest: a kept volume or root, or a
/// machine's own disks.
fn keeps_disks(unit: &crate::compose::Unit) -> bool {
    unit.source.is_machine()
        || unit.persist_root_backing.is_some()
        || unit.volumes.iter().any(keeps_disk)
}

/// Record `<svc-dir>/vsock.sock` for each service. Only guests with vk-agent use it for exec.
/// `vk list --stale` checks `build:` images against recipes with the same contexts and build
/// arguments as `compose_build_units`.
fn service_entries(args: &RunArgs, planned: &PlannedServices) -> Vec<crate::vms::ServiceEntry> {
    planned
        .units
        .iter()
        .map(|(prov, dir, unit)| {
            let stale_recipe = match &unit.source {
                crate::compose::Source::Build {
                    dockerfiles,
                    context,
                    build_contexts,
                    target,
                    args: unit_args,
                } => {
                    let mut build_args = args.build_args.clone();
                    build_args.extend(unit_args.iter().cloned());
                    Some(crate::vms::StaleRecipe {
                        dockerfiles: dockerfiles.clone(),
                        contexts: vec![context.clone(); dockerfiles.len()],
                        build_contexts: build_contexts.clone(),
                        build_args,
                        target: target.clone(),
                        root_ext4: prov.ext4.clone(),
                    })
                }
                crate::compose::Source::Image(_) | crate::compose::Source::Bundle { .. } => None,
            };
            crate::vms::ServiceEntry {
                name: prov.name.clone(),
                exec_addr: format!("vsock-auto://{}/vsock.sock:{VSOCK_PORT}", dir.display()),
                stale_recipe,
            }
        })
        .collect()
}

/// The builder wiring the service manager needs to build a profiled-down `build:` service
/// on demand at its first start — the same embedded kernel/agent, cache and build args the
/// up-front `build_compose_images` used, so an on-demand build restores from the same cache.
fn manager_build_opts(args: &RunArgs, kernel: &Path, agent: &Path) -> crate::units::BuildOpts {
    crate::units::BuildOpts {
        build_args: args.build_args.clone(),
        kernel: kernel.to_path_buf(),
        agent: agent.to_path_buf(),
        cache: crate::build::CacheDest::Configured(args.cache.clone()),
        // Dev `vk run --compose` service builds share the run's `--build-net` / build-audit.
        local_scope: None,
        net: args.build_net.clone(),
        audit: args.build_audit_egress,
        record: None,
        base_registry: args.base_registry.clone(),
    }
}

/// The build options common to every compose service build (the embedded kernel/agent, the
/// instruction cache, egress policy). Per-service inputs/target/args/out are filled in by
/// the caller; [`build_units`](crate::build::build_units) reads them from each `BuildUnit`
/// instead, so the `out`/`dockerfiles`/`build_args` left here are unused on that path.
pub fn service_build_options(args: &RunArgs, kernel: &Path, agent: &Path) -> crate::build::Options {
    crate::build::Options {
        dockerfiles: Vec::new(),
        target: None,
        stage_guests: Default::default(),
        contexts: Vec::new(),
        build_contexts: Vec::new(),
        out: None,
        out_disk: None,
        print_plan: false,
        kernel: Some(kernel.to_path_buf()),
        agent: Some(agent.to_path_buf()),
        cache: crate::build::CacheDest::Configured(args.cache.clone()),
        base_registry: args.base_registry.clone(),
        build_cache: crate::build::BuildCache::default(),
        journal: false,
        // Run roots boot read-only under an overlay; qcow2 keeps the backing file compact.
        out_format: crate::build::ImageFormat::Qcow2,
        tmp_tmpfs: false,
        build_args: args.build_args.clone(),
        net: args.build_net.clone(),
        audit: args.build_audit_egress,
        record: None,
        require_cached: args.require_cached,
        build_jobs: None,
        debug: false,
        progress_sink: None,
    }
}

/// Build options for a `-f <Dockerfile>` boot. Override a service build's Dockerfiles,
/// contexts, target, output, and job limit while retaining its cache, egress policy, and
/// build arguments. `--build-audit-egress` audits this build's RUN egress;
/// `--audit-egress` audits the booted guest, matching `--net`/`--build-net`.
pub fn dockerfile_build_options(
    args: &RunArgs,
    kernel: &Path,
    agent: &Path,
    out: PathBuf,
    build_jobs: Option<std::num::NonZeroUsize>,
) -> crate::build::Options {
    crate::build::Options {
        dockerfiles: args.dockerfiles.clone(),
        target: args.target.clone(),
        contexts: args.contexts.clone(),
        build_contexts: args.build_contexts.clone(),
        out: Some(out),
        build_jobs,
        ..service_build_options(args, kernel, agent)
    }
}

/// Map the selected compose services to [`BuildUnit`](crate::build::BuildUnit)s for a
/// unified build. `build:` services with identical inputs (Dockerfile(s), contexts, and
/// resolved build args) merge into one unit — one plan, one target per service — so their
/// common stages build once; services with differing inputs, and each `image:` service,
/// become their own unit. `out_of` gives each service its export path (`None` = warm the
/// cache only). Build args are the global `--build-arg`s with the service's own `build.args`
/// layered on top (a service arg wins on a duplicate key). Each target is labelled with its
/// service name, so the returned [`Built`] map is keyed by service name.
pub fn compose_build_units(
    global_build_args: &[(String, String)],
    units: &[crate::compose::Unit],
    selected: &[usize],
    out_of: impl Fn(&crate::compose::Unit) -> Option<PathBuf>,
) -> Vec<crate::build::BuildUnit> {
    // A build group's identity: (dockerfiles, contexts, named contexts, resolved build args).
    // Services with an equal signature share one plan, so they merge into one multi-target unit.
    type BuildSig = (
        Vec<PathBuf>,
        Vec<PathBuf>,
        Vec<(String, PathBuf)>,
        Vec<(String, String)>,
    );
    let mut result: Vec<crate::build::BuildUnit> = Vec::new();
    let mut groups: Vec<(BuildSig, usize)> = Vec::new(); // signature -> index into `result`
    for &i in selected {
        let unit = &units[i];
        let target = |selector: Option<String>| crate::build::TargetSpec {
            label: unit.name.clone(),
            selector,
            out: out_of(unit),
        };
        match &unit.source {
            crate::compose::Source::Build {
                dockerfiles,
                context,
                build_contexts,
                target: stage,
                args: unit_args,
            } => {
                // compose semantics: one context for all the service's files.
                let contexts = vec![context.clone(); dockerfiles.len()];
                let mut build_args = global_build_args.to_vec();
                build_args.extend(unit_args.iter().cloned());
                // The named contexts are part of the identity: two services differing only in
                // their `additional_contexts` must not be merged into one unit.
                let sig = (
                    dockerfiles.clone(),
                    contexts.clone(),
                    build_contexts.clone(),
                    build_args.clone(),
                );
                // Order-sensitive on build_args and build_contexts: two services declaring the
                // same ones in a different order won't merge, though they key identically (the
                // plan holds the contexts in a map). A missed optimization, not a bug.
                if let Some((_, ri)) = groups.iter().find(|(s, _)| *s == sig) {
                    result[*ri].targets.push(target(stage.clone()));
                } else {
                    groups.push((sig, result.len()));
                    result.push(crate::build::BuildUnit {
                        label: unit.name.clone(),
                        input: crate::build::UnitInput::Build {
                            dockerfiles: dockerfiles.clone(),
                            contexts,
                            build_contexts: build_contexts.clone(),
                        },
                        build_args,
                        targets: vec![target(stage.clone())],
                    });
                }
            }
            crate::compose::Source::Image(image) => result.push(crate::build::BuildUnit {
                label: unit.name.clone(),
                input: crate::build::UnitInput::Image(image.clone()),
                build_args: global_build_args.to_vec(),
                targets: vec![target(None)],
            }),
            // Built already: `vk build` made the bundle.
            crate::compose::Source::Bundle { .. } => {}
        }
    }
    result
}

/// Spawn the host side of the SSH-agent forward: `vk forward` binds the VMM's per-port
/// vsock socket (`<vsock.sock>_<port>`) and splices each guest connection, at most
/// [`SSH_AGENT_MAX_CONNS`] at once, to the host's `$SSH_AUTH_SOCK`. Long-lived for the VM's
/// lifetime; the caller kills it on teardown.
fn spawn_ssh_agent_forward(vsock: &Path, host_sock: &OsStr, work: &Path) -> Result<Child> {
    let mut listen = vsock.to_path_buf().into_os_string();
    listen.push(format!("_{SSH_AGENT_VSOCK_PORT}"));
    let log = std::fs::File::create(work.join("ssh-agent-forward.log"))
        .context("creating the ssh-agent forward log")?;
    let mut cmd = Command::new(crate::spawn::self_exe());
    cmd.arg("forward")
        .arg("--listen")
        .arg(&listen)
        .arg("--to")
        .arg(host_sock)
        .arg("--max-conns")
        .arg(SSH_AGENT_MAX_CONNS.to_string())
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // self-reap if virtkit dies before teardown (spawn_tied)
    crate::spawn::spawn_tied(cmd).context("spawning the ssh-agent forward")
}

/// Spawn the host side of the `--host-exec` channel: a `vk-agent serve` listening on
/// the VMM's bridged per-port socket (`<vsock.sock>_<HOST_EXEC_PORT>`), which the
/// guest's `/run/vk/host.sock` forwarder dials. The serve runs with the `--workdir`
/// (else our own cwd) as its working directory, so a guest `exec --dir .` resolves
/// against the shared tree; `--host-exec-wrapper` forces every command through an
/// allowlist program, which runs there and gets that `--dir` as `$VK_EXEC_DIR`.
/// Without a wrapper the guest can run any host command as the host user — the opt-in
/// contract of `--host-exec`. The serve inherits virtkit's host environment so the
/// commands it runs (docker, a browser, …) have a working host PATH/HOME; the
/// wrapper's own allowlist gates the *client* env on top.
/// Long-lived for the VM's lifetime; the caller kills it on teardown, and
/// `spawn_tied` reaps it if virtkit dies first. Its log is capped: the guest decides how
/// much it says.
///
/// With `service_exec`, a wrapper is present ([`wants_service_exec`]). A command named `vk`
/// goes to `vk service-exec <work>` instead: only `vk exec --service` into this run's
/// services, with the dedicated channel's concurrency limit. It runs in the serve's
/// directory; `work` is absolute and need not be its cwd.
fn spawn_host_exec_serve(
    vsock: &Path,
    agent: &Path,
    args: &RunArgs,
    work: &Path,
    service_exec: bool,
) -> Result<Child> {
    let listen = crate::vmm::hybrid_socket(vsock, HOST_EXEC_PORT);
    let services = service_exec
        .then(|| {
            crate::hostexec::service_exec_command(work, crate::hostexec::HostForms::EXEC, None)
        })
        .transpose()?;
    let log = std::fs::File::create(work.join("host-exec-serve.log"))
        .context("creating the host-exec serve log")?;
    let log = crate::hostexec::capped_log_pipe(log, crate::hostexec::SERVE_LOG_MAX)?;
    let mut cmd = Command::new(agent);
    cmd.args(host_exec_serve_args(
        &listen,
        args.host_exec_wrapper.as_deref(),
        &args.host_exec_env,
        services
            .as_ref()
            .map(|(exe, wrapper_args)| (exe.as_path(), wrapper_args.as_slice())),
    ));
    if let Some(dir) = &args.workdir {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    crate::spawn::spawn_tied(cmd).context("spawning the host-exec serve")
}

/// Argv for the host-side `--host-exec` serve: `-s <listen> serve`, plus the
/// allowlist wrapper (`--exec-wrapper`) and its client-env globs
/// (`--exec-wrapper-env`) when a wrapper was given. Without a wrapper the serve
/// runs commands unrestricted — the opt-in contract of `--host-exec`.
///
/// `services` supplies this vk and its arguments ([`crate::hostexec::service_exec_command`]).
/// With a wrapper, `--vk-wrapper` routes a command named `vk` to
/// `vk service-exec <dir> -- …`: only `vk exec --service` into that dir's services, at most
/// [`crate::hostexec::SERVICE_EXEC_MAX_CONCURRENT`] at once. Without a wrapper, no route is needed.
fn host_exec_serve_args(
    listen: &Path,
    wrapper: Option<&Path>,
    env_globs: &[String],
    services: Option<(&Path, &[String])>,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec!["-s".into(), listen.into(), "serve".into()];
    if let Some(wrapper) = wrapper {
        argv.push("--exec-wrapper".into());
        argv.push(wrapper.into());
        for glob in env_globs {
            argv.push("--exec-wrapper-env".into());
            argv.push(glob.into());
        }
        if let Some((vk, vk_args)) = services {
            argv.push("--vk-wrapper".into());
            argv.push(vk.into());
            for arg in vk_args {
                argv.push("--vk-wrapper-arg".into());
                argv.push(arg.into());
            }
            argv.push("--vk-wrapper-max-concurrent".into());
            argv.push(
                crate::hostexec::SERVICE_EXEC_MAX_CONCURRENT
                    .to_string()
                    .into(),
            );
        }
    }
    argv
}

/// Whether a compose run's primary gets `vk-agent exec --service` into the run's services
/// (`has_services`), over its host command channel confined to that form. Beside a
/// `--host-exec-wrapper` (a `vk dev` environment's host commands) the channel serves both,
/// each confined to its own; `--host-exec` without a wrapper opens the channel whole, which
/// already runs anything. Never with --no-service-exec, nor with an image init, which runs
/// no agent init to give it.
fn wants_service_exec(args: &RunArgs, has_services: bool) -> bool {
    (!args.host_exec || args.host_exec_wrapper.is_some())
        && !args.no_service_exec
        && !args.init.is_image()
        && has_services
}

/// How `--ssh-agent`/`--ssh-host`/`[dev.ssh]` resolve for a launch: the host agent socket to
/// expose, the public keys it may offer (`None` = the whole agent, `Some(v)` = filter to `v`),
/// and the `~/.ssh/config` stanzas to inject into the guest.
struct SshAgentSetup {
    upstream: std::ffi::OsString,
    allow_pub: Option<Vec<PathBuf>>,
    guest_config: Option<String>,
}

/// Resolve the SSH-agent forwarding for this launch. `--ssh-host` implies forwarding and
/// restricts it to the named `~/.ssh/config` aliases (their keys + injected config); a bare
/// `--ssh-agent` forwards the whole agent. Returns `None` if forwarding is off or the host
/// has no `$SSH_AUTH_SOCK`.
/// Encode OpenSSH public keys for the kernel cmdline: `type:base64` entries
/// joined by commas (the cmdline is whitespace-split, so spaces and the key
/// comment are dropped); the agent decodes each back to `type base64` and hands
/// it to ssh-serve as an authorized key.
fn encode_ssh_keys(keys: &[String]) -> Result<String> {
    let mut encoded = Vec::new();
    for key in keys {
        let mut parts = key.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some(key_type), Some(base64)) => encoded.push(format!("{key_type}:{base64}")),
            _ => {
                bail!("--ssh-key {key:?} is not an OpenSSH public key (expected `type base64 ...`)")
            }
        }
    }
    Ok(encoded.join(","))
}

/// A login name safe to splice into the whitespace-split kernel cmdline (see
/// `read_cmdline` in vk-agent): non-empty and restricted to the portable POSIX
/// username charset, so whitespace or `=` can't corrupt `VIRTKIT_SSH_USER=` or
/// the tokens around it.
pub fn parse_ssh_user(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must not be empty".into());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "{s:?} is not a valid login name (allowed: letters, digits, `_`, `-`, `.`)"
        ));
    }
    Ok(s.to_string())
}

/// The default `--ssh` identities: the standard public keys under `~/.ssh`.
fn default_ssh_pubkeys() -> Result<Vec<String>> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("--ssh with no --ssh-key needs $HOME to find ~/.ssh")?;
    let keys = ssh_pubkeys_in(&home.join(".ssh"));
    if keys.is_empty() {
        bail!(
            "--ssh: no public key under {} (id_ed25519/id_ecdsa/id_rsa) — pass --ssh-key",
            home.join(".ssh").display()
        );
    }
    Ok(keys)
}

// Each standard identity file holds a single key; `encode_ssh_keys` keys off the
// first `type base64` pair, so only the first key of a file (were it multi-line) is
// authorized — a non-issue for the id_*.pub these read.
fn ssh_pubkeys_in(ssh_dir: &Path) -> Vec<String> {
    ["id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"]
        .iter()
        .filter_map(|name| std::fs::read_to_string(ssh_dir.join(name)).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn ssh_agent_setup(args: &RunArgs) -> Option<SshAgentSetup> {
    if !args.ssh_agent
        && args.ssh_hosts.is_empty()
        && args.ssh_allow_pub.is_none()
        && args.ssh_guest_config.is_none()
    {
        return None;
    }
    let Some(upstream) = std::env::var_os("SSH_AUTH_SOCK") else {
        eprintln!("virtkit: SSH agent requested but SSH_AUTH_SOCK is unset — not forwarding");
        return None;
    };
    // The dev `[dev.ssh]` path resolves its own allowlist and guest config; take them as-is
    // (`allow_pub` None ⇒ whole agent, Some ⇒ filtered).
    if args.ssh_allow_pub.is_some() || args.ssh_guest_config.is_some() {
        return Some(SshAgentSetup {
            upstream,
            allow_pub: args.ssh_allow_pub.clone(),
            guest_config: args.ssh_guest_config.clone(),
        });
    }
    if args.ssh_hosts.is_empty() {
        // Bare `--ssh-agent`: forward the whole agent, no injected config.
        return Some(SshAgentSetup {
            upstream,
            allow_pub: None,
            guest_config: None,
        });
    }
    // --ssh-host: resolve the chosen aliases, collect their keys' .pub files (the agent
    // filter allowlist) and a minimal guest config so `ssh <alias>` resolves in the VM.
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let cfg = std::fs::read_to_string(home.join(".ssh/config")).unwrap_or_default();
    let entries = crate::sshconf::resolve(&cfg, &args.ssh_hosts, &home);
    for want in &args.ssh_hosts {
        if !entries.iter().any(|e| &e.alias == want) {
            eprintln!("virtkit: --ssh-host {want}: not found in ~/.ssh/config — skipped");
        }
    }
    let mut allow_pub = Vec::new();
    let mut guest_config = String::new();
    for e in &entries {
        guest_config.push_str(&e.stanza());
        guest_config.push('\n');
        if e.identity_files.is_empty() {
            eprintln!(
                "virtkit: --ssh-host {}: no IdentityFile — its key can't be exposed",
                e.alias
            );
        }
        for id in &e.identity_files {
            let mut p = id.clone().into_os_string();
            p.push(".pub");
            allow_pub.push(PathBuf::from(p));
        }
    }
    Some(SshAgentSetup {
        upstream,
        allow_pub: Some(allow_pub),
        guest_config: Some(guest_config),
    })
}

/// Spawn the host side of a key-filtered SSH-agent forward: `vk ssh-agent-proxy` binds
/// the VMM's per-port vsock socket and relays to `$SSH_AUTH_SOCK`, exposing only `allow_pub`.
fn spawn_ssh_agent_proxy(
    vsock: &Path,
    upstream: &OsStr,
    allow_pub: &[PathBuf],
    work: &Path,
) -> Result<Child> {
    let mut listen = vsock.to_path_buf().into_os_string();
    listen.push(format!("_{SSH_AGENT_VSOCK_PORT}"));
    let log = std::fs::File::create(work.join("ssh-agent-forward.log"))
        .context("creating the ssh-agent forward log")?;
    let mut cmd = Command::new(crate::spawn::self_exe());
    cmd.arg("ssh-agent-proxy")
        .arg("--listen")
        .arg(&listen)
        .arg("--upstream")
        .arg(upstream);
    for p in allow_pub {
        cmd.arg("--allow").arg(p);
    }
    // self-reap if virtkit dies before teardown (spawn_tied)
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    crate::spawn::spawn_tied(cmd).context("spawning the ssh-agent proxy")
}

/// Show what booted and who ran the probe when no command is available.
const BOOT_INFO_PROBE: &str =
    "echo PID1=$(cat /proc/1/comm); id; uname -a; cat /etc/os-release | head -1";

/// Return the entrypoint to prepend to a trailing command and the fallback argv
/// to use without one. The fallback is the `--primary` service's entrypoint and
/// CMD, as in `docker compose run <svc>`, or the image's own pair when
/// `--image-command` supplies `image_cmd`, as in `docker run`.
///
/// With `--init entrypoint`, PID 1 already runs that command. Return two empty
/// values to avoid repeating machine setup. A trailing command runs on its own,
/// and without one the guest runs the boot-info probe.
fn exec_channel_argv<'a>(
    init: InitSource,
    image_entrypoint: &'a [String],
    image_cmd: Option<&[String]>,
    primary: Option<&vk_core::runcfg::RunConfig>,
) -> (&'a [String], Vec<String>) {
    if init == InitSource::Entrypoint {
        return (&[], Vec::new());
    }
    let fallback = match (primary, image_cmd) {
        (Some(c), _) => c.argv(),
        (None, Some(cmd)) => image_entrypoint.iter().chain(cmd).cloned().collect(),
        (None, None) => Vec::new(),
    };
    (image_entrypoint, fallback)
}

/// Like `docker run`, `vk run` executes argv directly so images need no shell.
#[derive(Debug, PartialEq, Eq)]
enum GuestCommand {
    /// An argv executed as is. Never empty.
    Exec(Vec<String>),
    /// A script for the guest's `sh -c`.
    Shell(String),
}

impl GuestCommand {
    /// The argv the agent executes.
    fn into_argv(self) -> Vec<String> {
        match self {
            Self::Exec(argv) => argv,
            Self::Shell(script) => vec!["sh".into(), "-c".into(), script],
        }
    }
}

/// Append trailing arguments to the image's entrypoint, even a single argument.
/// Without an entrypoint, one argument is a shell one-liner (`-- 'echo a | nc b 1234'`).
/// Several pass through unchanged (`-- sh -c 'complex | script'`).
/// With no trailing arguments, use the `--primary` or `--image-command` fallback,
/// or the boot-info probe if neither supplies a command.
fn guest_command(
    command: &[String],
    image_entrypoint: &[String],
    fallback_argv: &[String],
) -> GuestCommand {
    // Both empty-command cases precede the last arm, so its argv is nonempty.
    match (command, image_entrypoint) {
        ([script], []) => GuestCommand::Shell(script.clone()),
        ([], _) if fallback_argv.is_empty() => GuestCommand::Shell(BOOT_INFO_PROBE.into()),
        ([], _) => GuestCommand::Exec(fallback_argv.to_vec()),
        (_, entrypoint) => GuestCommand::Exec(entrypoint.iter().chain(command).cloned().collect()),
    }
}

/// Prefer the `--workdir` share (WORKDIR_MOUNT) so output reaches the host.
/// Otherwise use the image's WORKDIR, leaving `/` to the agent's default.
fn guest_workdir(image_workdir: &str, workdir_share: bool) -> Option<String> {
    if workdir_share {
        Some(WORKDIR_MOUNT.into())
    } else if !image_workdir.is_empty() && image_workdir != "/" {
        Some(image_workdir.into())
    } else {
        None
    }
}

/// The image's environment as the exec channel carries it (`NAME=value`).
fn guest_command_env(image_env: &[(String, String)]) -> Vec<String> {
    image_env.iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// A disconnect is quick if the command or shell attempt lasted less than this long.
const QUICK_LOSS: Duration = Duration::from_secs(10);

/// How many quick losses in a row end the run.
const MAX_QUICK_LOSSES: u32 = 5;

/// Consecutive quick losses for the run's command or shell.
#[derive(Default)]
struct QuickLosses(u32);

impl QuickLosses {
    /// `ran` is the elapsed time since the command or shell attempt began.
    /// At [`QUICK_LOSS`] or longer, reset the count and retry immediately.
    /// Otherwise the delay starts at one second and doubles with each retry.
    /// [`MAX_QUICK_LOSSES`] consecutive quick losses end the run.
    fn record(&mut self, ran: Duration) -> Result<Duration> {
        if ran >= QUICK_LOSS {
            self.0 = 0;
            return Ok(Duration::ZERO);
        }
        self.0 += 1;
        if self.0 >= MAX_QUICK_LOSSES {
            bail!(
                "the guest went away within {}s of the command's start {} times in a row",
                QUICK_LOSS.as_secs(),
                self.0
            );
        }
        Ok(Duration::from_secs(1 << (self.0 - 1)))
    }
}

/// Report the reboot and next action, e.g. "re-running the command".
/// A stop interrupts `pause`. The caller checks for poweroff afterward.
async fn pause_after_reboot(pause: Duration, resuming: &str, stopping: &CancellationToken) {
    if pause.is_zero() {
        crate::quiet::enote!("virtkit: guest rebooted — {resuming}");
        return;
    }
    crate::quiet::enote!(
        "virtkit: guest rebooted — {resuming} in {}s",
        pause.as_secs()
    );
    tokio::select! {
        () = tokio::time::sleep(pause) => {}
        () = stopping.cancelled() => {}
    }
}

/// How often an inactivity-managed detached run re-checks that its guest is still there:
/// the guest watchdog's own resolution, capped at ten seconds so a self-poweroff is noticed
/// promptly. A zero timeout arms no watchdog and so has no poweroff to catch — it polls
/// slowly, just often enough to notice a guest that died some other way.
fn status_poll_period(inactivity_timeout_secs: Option<u64>) -> Duration {
    Duration::from_secs(
        inactivity_timeout_secs
            .filter(|secs| *secs > 0)
            .map_or(60, |secs| secs.min(10)),
    )
}

/// Whether `name` is a host-owned entry at the top of a run's state dir: boot images,
/// listening sockets, logs and accounting read by the host, service directories, or the
/// files `vk dev` keeps there ([`crate::devstate::DEV_CONTROL_ENTRIES`]). Guest writes to
/// these entries could steer the host or another VM. Staging siblings with `.tmp` or
/// `.raw.tmp` appended count too. Matching ignores ASCII case (`SVC-db` matches `svc-db`);
/// a name outside ASCII counts as well, as a casefold directory's Unicode folding could
/// take it for one (`ſvc-db`).
pub fn is_host_state_entry(name: &OsStr) -> bool {
    use crate::uefi::{
        CONSOLE_SOCKET, GENERATION_ID, GUEST_AGENT_SOCKET, SYSTEM_UUID, TAP_SPEC, TPM_STATE,
        UEFI_VARS,
    };
    use crate::vmm::CONTROL_SOCKET;
    const NAMES: &[&str] = &[
        // the primary's image, with its config sidecar
        ROOT_IMAGE,
        ROOT_IMAGE_CONFIG,
        CONSOLE_LOG,
        VMM_LOG,
        SWITCH_LOG,
        NET_BYTES,
        AUDIT_LOG,
        "atop",
        "ssh-agent-forward.log",
        "host-exec-serve.log",
        "service-exec.log",
        // `--ssh-client`
        crate::sshclient::KEY,
        "id_ed25519.pub",
        crate::sshclient::CONFIG,
        crate::sshclient::SHIM_DIR,
        // compose `persist` backings and named volumes, anchored here by a `--state-dir`
        "roots",
        "overlays",
        "volumes",
        // `vk publish --state-dir`
        "publish",
        // a UEFI bundle's machine
        UEFI_VARS,
        GENERATION_ID,
        SYSTEM_UUID,
        TPM_STATE,
        TAP_SPEC,
        crate::diskagent::DISK,
        GUEST_AGENT_SOCKET,
        CONSOLE_SOCKET,
        CONTROL_SOCKET,
        vk_vmm::display::VNC_SOCKET,
    ];
    const PREFIXES: &[&str] = &[
        "svc-",
        // the VMM's socket and its per-port listeners, `vsock.sock_<port>`
        "vsock.sock",
        "socket-fwd-",
        // staging names: `vk_fs::write_atomic`'s, the SSH key's
        ".",
    ];
    if !name.as_encoded_bytes().is_ascii() {
        return true;
    }
    let name = name.as_encoded_bytes().to_ascii_lowercase();
    // `<entry>.tmp`, or the test build backend's `<entry>.raw.tmp`.
    let name = name
        .strip_suffix(b".tmp")
        .map(|n| n.strip_suffix(b".raw").unwrap_or(n))
        .unwrap_or(name.as_slice());
    // A UEFI bundle's disk overlays, `disk<N>.qcow2`.
    let uefi_disk = name
        .strip_prefix(b"disk")
        .and_then(|r| r.strip_suffix(b".qcow2"))
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit));
    uefi_disk
        || NAMES
            .iter()
            .chain(crate::devstate::DEV_CONTROL_ENTRIES)
            .any(|n| name == n.as_bytes())
        || PREFIXES.iter().any(|p| name.starts_with(p.as_bytes()))
}

/// With service exec enabled, refuse guest writes to the state dir or its host-owned entries.
/// The host finds services by their `svc-<name>` directories and sockets; replacing or adding
/// one could redirect it to another VM. Shares below other entries, such as `vk dev`'s managed
/// storage, cannot reach them and are allowed. A `socket` volume counts, as the guest connects
/// through it: `${state}/vsock.sock` would hand it the VMM. Nothing checked may reach the state
/// dir through a name below another writable share, nor pass through one inside it: the guest
/// could swap that name for a symlink to an entry once booted, which a socket's forward or a
/// later service's boot would follow. See [`is_host_state_entry`].
fn check_service_exec_state_dir<'a>(
    work: &Path,
    volumes: impl IntoIterator<Item = &'a crate::compose::Volume> + Clone,
    workdir: Option<&'a Path>,
) -> Result<()> {
    const WAY_OUT: &str = "the primary's service exec, and a `vk dev` primary's endpoint \
                           listing, need a state dir the guest cannot write: move the share \
                           off the state dir, or pass a --state-dir outside every writable \
                           share (for `vk run`, --no-service-exec drops service exec)";
    crate::sshclient::check_state_dir_is_host_only(
        work,
        volumes.clone(),
        workdir.map(|d| (d, WORKDIR_MOUNT)),
    )
    .context(WAY_OUT)?;
    // A share at or under one of vk's entries: the check above allows those. A `disk` volume
    // counts, as the guest writes its backing file: `${state}/root.qcow2:/dev/vdb:disk`; so
    // does a `socket` one.
    let (dir, dir_way) = walk_to_be(work)?;
    // Record each destination, every location on the way, and whether the guest can repoint
    // names below it through a writable directory share. The boot and a socket's forward
    // follow the path as given.
    let checked = volumes
        .into_iter()
        .filter(|v| v.socket || !(v.read_only || v.overlay))
        .map(|v| {
            // Only project volumes may use the reserved `volumes/` directory.
            let own = v.named.as_ref().is_some_and(|n| !n.shared);
            (
                v.host.as_path(),
                v.guest.as_str(),
                !(v.socket || v.disk),
                own,
            )
        })
        .chain(workdir.map(|d| (d, WORKDIR_MOUNT, true, false)))
        .map(|(given, guest, dir_share, own)| {
            let (host, way) = walk_to_be(given)?;
            Ok((given, host, way, guest, dir_share, own))
        })
        .collect::<Result<Vec<_>>>()?;
    let below_a_share = |way: &[PathBuf], scope: &dyn Fn(&Path) -> bool| {
        way.iter().find_map(|at| {
            checked.iter().find(|(_, share, _, _, dir_share, _)| {
                *dir_share && at != share && at.starts_with(share) && scope(share)
            })
        })
    };
    // The host reaches the services through the state dir by the path it was given.
    if let Some((_, share, _, outer_guest, ..)) = below_a_share(&dir_way, &|_| true) {
        bail!(
            "the state dir {} is reached through {}, which the guest writes through \
             {outer_guest}: it could repoint a name on the way at a directory of its own; {WAY_OUT}",
            work.display(),
            share.display()
        );
    }
    for (given, host, way, guest, _, own) in &checked {
        let in_state = host.starts_with(&dir);
        let mut way = way.clone();
        way.push(host.clone());
        if let Some((_, share, _, outer_guest, ..)) =
            below_a_share(&way, &|share| in_state || share.starts_with(&dir))
        {
            bail!(
                "{}, in, into or through the state dir {}, passes through {}, which the guest writes \
                 through {outer_guest}: it could swap a directory on the way for a symlink to an \
                 entry vk keeps there, which {guest} would then reach; move one out of the \
                 other, or pass --no-service-exec to `vk run`",
                given.display(),
                dir.display(),
                share.display()
            );
        }
        // At the state dir itself it is no entry; `check_state_dir_is_host_only` has it.
        let Ok(rel) = host.strip_prefix(&dir) else {
            continue;
        };
        let entry = rel
            .components()
            .next()
            .map(|c| c.as_os_str())
            .filter(|e| is_host_state_entry(e))
            .filter(|e| !(*own && *e == "volumes"));
        if let Some(entry) = entry {
            bail!(
                "{} in the state dir {} is what vk keeps there for the host, and the guest \
                 could write {} through {guest}: share it read-only or not at all (a socket \
                 not at all), or pass --no-service-exec to `vk run`",
                Path::new(entry).display(),
                dir.display(),
                host.display()
            );
        }
    }
    Ok(())
}

/// Return `path`'s destination, including a disk backing and parents the boot has yet to
/// create, and every location visited, including names in symlink targets. Walk one name
/// at a time as the kernel would: follow symlink targets in place, resolve `..` from the
/// current location, and append missing names as creation would. Reject dangling symlinks:
/// what they would create is not the name read here.
fn walk_to_be(path: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    use std::collections::VecDeque;
    use std::path::Component;
    /// Linux's `MAXSYMLINKS`: what one lookup follows before failing with `ELOOP`.
    const MAX_LINKS: usize = 40;
    let resolving = || format!("resolving {}", path.display());
    let mut at = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        std::env::current_dir().with_context(resolving)?
    };
    let mut pending: VecDeque<_> = path
        .components()
        .filter(|c| !matches!(c, Component::RootDir | Component::Prefix(_)))
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut visited = Vec::new();
    let mut followed = 0;
    // For each symlink whose target is being walked, how many names follow that target.
    let mut in_targets: Vec<usize> = Vec::new();
    while let Some(name) = pending.pop_front() {
        in_targets.retain(|&after| pending.len() >= after);
        if name == ".." {
            at.pop();
            continue;
        }
        if name == "." {
            continue;
        }
        let next = at.join(&name);
        visited.push(next.clone());
        // Every name is looked up, past a missing one too: a `..` can step back onto names
        // that exist.
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                followed += 1;
                if followed > MAX_LINKS {
                    bail!("{}: too many levels of symbolic links", resolving());
                }
                let target = std::fs::read_link(&next).with_context(resolving)?;
                if target.is_absolute() {
                    at = PathBuf::from("/");
                }
                in_targets.push(pending.len());
                for c in target.components().rev() {
                    if !matches!(c, Component::RootDir | Component::Prefix(_)) {
                        pending.push_front(c.as_os_str().to_owned());
                    }
                }
            }
            Ok(_) => at = next,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !in_targets.is_empty() {
                    bail!("{}: a symlink on the way points nowhere", resolving());
                }
                at = next;
            }
            Err(e) => return Err(e).with_context(resolving),
        }
    }
    Ok((at, visited))
}

/// Predict the primary's virtio-fs shares before boot from its workdir, CLI and compose
/// volumes, and atop archive. `build_and_boot` checks this against the shares it builds.
fn shares_directories(args: &RunArgs, primary_volumes: &[crate::compose::Volume]) -> bool {
    args.workdir.is_some()
        || args.atop.is_some()
        || primary_volumes
            .iter()
            .chain(&args.volumes)
            .any(crate::compose::Volume::is_virtiofs)
}

/// Write the managed SSH client setup and return its public key.
///
/// An explicit `--state-dir` keeps the key and config addressable across runs.
fn provision_ssh_client(
    args: &RunArgs,
    work: &Path,
    vsock: &Path,
    compose_units: &[crate::compose::Unit],
    primary_volumes: &[crate::compose::Volume],
) -> Result<String> {
    if args.state_dir.is_none() {
        bail!(
            "--ssh-client needs --state-dir: its key, config and client shims live there \
             and are meant to outlast the run"
        );
    }
    crate::sshclient::check_state_dir_is_host_only(
        work,
        // A writable share from any service can compromise the host artifacts.
        primary_volumes
            .iter()
            .chain(&args.volumes)
            .chain(compose_units.iter().flat_map(|u| &u.volumes)),
        // `--workdir` is a separate, always-writable share.
        args.workdir.as_deref().map(|d| (d, WORKDIR_MOUNT)),
    )?;
    let managed = crate::sshclient::Managed::new(work)?;
    managed.provision(
        &args.ssh_alias,
        &args.ssh_user,
        &format!("vsock-auto://{}:{SSH_VSOCK_PORT}", vsock.display()),
        std::env::var_os("PATH").as_deref(),
    )
}

/// Limit one probe, including its dial, so a silent peer cannot block the boot deadline.
const SSH_PROBE_BUDGET: Duration = Duration::from_secs(2);

/// Wait for the guest SSH server's identification string. RFC 4253 §4.2 requires the
/// server to send it first, so `SSH-` proves the port is serving SSH where a successful
/// connection alone would not. The probe opens a fresh connection directly and drops it
/// without authentication.
async fn wait_ssh_serving(
    ch: &mut Child,
    addr: &SocketAddr,
    console: &Path,
    deadline: Instant,
    boot_timeout_secs: u64,
) -> Result<()> {
    loop {
        // An exited VMM is a boot failure, not a slow listener.
        if let Some(status) = ch.try_wait()? {
            bail!("{}", boot_failure(console, status));
        }
        let last = match ssh_greets(addr, SSH_PROBE_BUDGET).await {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        if Instant::now() >= deadline {
            bail!(
                "the guest agent is up but its SSH server never started accepting after \
                 {boot_timeout_secs}s: {last:#}\n{}",
                tail(console, 20)
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Dial the guest's SSH port and read the identification prefix. The timeout includes
/// `raw_connect`, so a stalled VMM socket cannot keep the caller past its deadline.
async fn ssh_greets(addr: &SocketAddr, budget: Duration) -> Result<()> {
    tokio::time::timeout(budget, async {
        let mut conn = vk_core::net::raw_connect(addr).await?;
        let mut banner = [0u8; 4];
        conn.read_exact(&mut banner)
            .await
            .with_context(|| format!("reading the SSH greeting from {addr}"))?;
        ensure!(
            &banner == b"SSH-",
            "the port answered \"{}\", which is not an SSH server",
            banner.escape_ascii()
        );
        Ok(())
    })
    .await
    .map_err(|_| anyhow!("no identification string within {budget:?}"))?
}

/// The effective env as a boot config file in `work`, for a boot that injects it rather than
/// building an initramfs around it. Mode 0600: env values may be secrets (the reason they stay
/// off the kernel cmdline).
fn scratch_boot_config(
    work: &Path,
    cfg: &vk_core::runcfg::RunConfig,
) -> Result<crate::scratch::ScratchFile> {
    let mut scratch = crate::scratch::scratch(work, "env.json")?;
    use std::io::Write;
    scratch.file.write_all(cfg.to_json().as_bytes())?;
    Ok(scratch)
}

/// Set `extra` (`--env`/`--env-file`, and what a run adds such as its shared caches' variables)
/// over `env`, the image's: each keeps the first inherited copy's place and every later copy
/// goes. The guest applies duplicate names in order, so the last value wins.
fn upsert_env(env: &mut Vec<(String, String)>, extra: &[(String, String)]) {
    for (k, v) in extra {
        let mut seen = false;
        env.retain_mut(|(ek, ev)| {
            if ek != k {
                return true;
            }
            if seen {
                return false;
            }
            seen = true;
            v.clone_into(ev);
            true
        });
        if !seen {
            env.push((k.clone(), v.clone()));
        }
    }
}

/// Refuse a guest env entry the guest cannot set, naming it: an empty name, `=` in a name,
/// or a NUL anywhere. Anything else — newlines, tabs, any UTF-8 — reaches the guest whole.
pub(crate) fn check_guest_env(env: &[(String, String)]) -> Result<()> {
    for (k, v) in env {
        if k.is_empty() || k.contains(['=', '\0']) {
            bail!("env var name {k:?} cannot be set in the guest");
        }
        if v.contains('\0') {
            bail!("env var {k:?} holds a NUL byte, which no environment can carry");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    ch: &mut Child,
    addr: &SocketAddr,
    control: &Path,
    ssh_probe: Option<&SocketAddr>,
    console: &Path,
    args: &RunArgs,
    ssh_config: Option<&str>,
    image_env: &[(String, String)],
    image_entrypoint: &[String],
    image_workdir: &str,
    fallback_argv: &[String],
    timings: &Timings,
    stopping: &CancellationToken,
    up: &std::cell::Cell<bool>,
) -> Result<()> {
    // Reuse the command, environment and working directory across reboots. As with
    // `docker run`, the base image's PATH makes its toolchains available.
    let env = guest_command_env(image_env);
    let argv = guest_command(&args.command, image_entrypoint, fallback_argv).into_argv();
    let workdir = guest_workdir(image_workdir, args.workdir.is_some());
    // A reboot-capable guest can reset mid-run: the keeper stays alive and brings it back on
    // the same disks. Each pass waits for the agent, re-applies the ssh config, and re-runs
    // the workload. A transport error while the keeper is alive is taken for a reboot. If the
    // command ends without a transport error, [`ended_by_reboot`] checks whether a reboot ended
    // it. The loop ends when the command finishes without a reboot, the agent fails to start it,
    // quick losses reach the limit, the VMM exits, or a stop begins before startup. Once
    // `stopping` is cancelled, a lost session signals shutdown.
    let mut quick_losses = QuickLosses::default();
    let mut first_pass = true;
    loop {
        let t_boot = Instant::now();
        let deadline = t_boot + Duration::from_secs(args.boot_timeout_secs);
        loop {
            // Drive nothing more in a guest a stop has begun taking down.
            if stopping.is_cancelled() {
                return Ok(());
            }
            if let Some(status) = ch.try_wait()? {
                // First boot: the VMM died before serving — a boot failure. On a later pass
                // it means the guest powered off during the reboot wait; end cleanly.
                if first_pass {
                    bail!("{}", boot_failure(console, status));
                }
                return Ok(());
            }
            if vk_core::status::get_status_within(addr, vk_core::status::BOOT_PROBE_BUDGET)
                .await
                .is_ok()
            {
                up.set(true);
                break;
            }
            if Instant::now() >= deadline {
                bail!(
                    "VM not ready after {}s\n{}",
                    args.boot_timeout_secs,
                    tail(console, 20)
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // The agent reports ready before ssh-serve binds. Wait for SSH so readiness covers
        // every service requested by this run.
        if let Some(ssh) = ssh_probe {
            wait_ssh_serving(ch, ssh, console, deadline, args.boot_timeout_secs).await?;
        }
        if first_pass {
            timings.record(Phase::Boot, "", t_boot.elapsed());
        }
        if let Some(cfg) = ssh_config {
            write_guest_ssh_config(addr, cfg, Some(&args.ssh_user)).await?;
        }
        // The guest has answered its status probe (booted, agent serving) and its ssh config
        // is in place. For a `--detach` run this is the moment to daemonize: redirect output
        // to the log and wake the foreground parent, which returns to the shell while this
        // process holds the VM below. A boot failure above bails before here, so it surfaces
        // in the foreground. A no-op unless this is the forked `--detach` child; only on the
        // first boot (the parent is long gone by a later reboot). If stopping, skip readiness
        // and command startup.
        if stopping.is_cancelled() {
            return Ok(());
        }
        if first_pass {
            // Before a detached parent is released: it then reports a run that is in place.
            publish_remembered(args);
        }
        if first_pass && args.detach {
            crate::detach::signal_ready(args.detach_log.as_deref())?;
        }
        let boot = crate::reboot::Boot::current(control);
        if args.shell {
            let t_shell = Instant::now();
            let outcome = run_shell(addr).await;
            // Read now: the wait for a reboot is not part of the shell's run time.
            let ran = t_shell.elapsed();
            match outcome {
                Ok(()) if ended_by_reboot(ch, addr, &boot, stopping).await => {
                    let pause = quick_losses.record(ran)?;
                    pause_after_reboot(pause, "reconnecting", stopping).await;
                    first_pass = false;
                    continue;
                }
                Ok(()) => return Ok(()),
                // Rebooting cannot supply a missing shell.
                Err(e) if crate::guestexec::is_start_failure(&e) => return Err(e),
                Err(e) if !stopping.is_cancelled() && ch.try_wait()?.is_none() => {
                    let pause = match quick_losses.record(ran) {
                        Ok(pause) => pause,
                        Err(gave_up) => return Err(e.context(gave_up)),
                    };
                    pause_after_reboot(pause, "reconnecting", stopping).await;
                    first_pass = false;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        let t_exec = Instant::now();
        // `-t`: run the command interactively under a remote pty wired to the local terminal
        // (`docker run -t`); otherwise relay its stdout/stderr straight through.
        let outcome = if args.tty {
            run_tty(addr, &argv, env.clone(), workdir.clone()).await
        } else {
            crate::guestexec::exec_command(
                addr,
                &argv,
                env.clone(),
                workdir.clone(),
                &crate::guestexec::OutputSink::Inherit,
            )
            .await
        };
        // Read now: the wait for a reboot is not part of the command's run time.
        let ran = t_exec.elapsed();
        let result = match outcome {
            Ok(_) if ended_by_reboot(ch, addr, &boot, stopping).await => {
                let pause = quick_losses.record(ran)?;
                pause_after_reboot(pause, "re-running the command", stopping).await;
                first_pass = false;
                continue;
            }
            Ok(result) => result,
            // Report the agent's error even if a stop has begun. It already names the
            // command, and rebooting cannot supply a missing program or working directory.
            Err(e) if crate::guestexec::is_start_failure(&e) => return Err(e),
            // A dropped exec channel with a live keeper is a reboot: wait and re-run. A transient
            // vsock error looks the same and can repeat a non-idempotent command.
            // Consecutive quick losses cap these retries.
            Err(e) if !stopping.is_cancelled() && ch.try_wait()?.is_none() => {
                let pause = match quick_losses.record(ran) {
                    Ok(pause) => pause,
                    Err(gave_up) => return Err(e.context(gave_up)),
                };
                pause_after_reboot(pause, "re-running the command", stopping).await;
                first_pass = false;
                continue;
            }
            Err(e) => {
                return Err(e).context(if args.tty {
                    "running the command in the guest (tty)"
                } else {
                    "running the command in the guest"
                });
            }
        };
        timings.record(Phase::Exec, "", ran);
        // Carry a signal as a typed failure, like a non-zero exit, so `vk run` and
        // `vk dev task` re-raise it as the attach path does instead of reporting success.
        guest_status(result)?;
        // Ordinarily the startup command owns the run lifetime. An inactivity-managed detached
        // run instead leaves the exec server available for later `vk exec` calls. Its status
        // requests do not count as activity, so they can also detect the watchdog exiting and
        // route through the normal host teardown. The VMM usually exits on guest poweroff, but
        // not every libkrun version reports it promptly; accepting either signal avoids a leak.
        if args.inactivity_timeout_secs.is_some() {
            // Only the rare VMM that misses its guest's poweroff needs these probes at all —
            // `try_wait` above catches the ordinary case within one poll — so they can afford
            // to be slow, and a starved guest must not be mistaken for one that is gone and
            // torn down under whatever `vk exec` is running. Probe failures do not decorrelate
            // (the load causing them is still there a poll later), so insist on a long streak.
            const PROBE_FAILURES_BEFORE_GONE: u32 = 6;
            let status_poll = status_poll_period(args.inactivity_timeout_secs);
            let mut failures = 0;
            while ch.try_wait()?.is_none() {
                if vk_core::status::get_status(addr).await.is_err() {
                    failures += 1;
                    if failures >= PROBE_FAILURES_BEFORE_GONE {
                        break;
                    }
                } else {
                    failures = 0;
                }
                // On stop, interrupt the sleep and switch to watching for VMM exit.
                tokio::select! {
                    () = tokio::time::sleep(status_poll) => {}
                    () = stopping.cancelled() => break,
                }
            }
        }
        return Ok(());
    }
}

/// How long to wait for the guest's agent to say whether the guest is rebooting, once a command
/// has ended. A guest that shuts down for a reboot may have stopped its agent already.
const REBOOT_ANSWER_WAIT: Duration = Duration::from_secs(30);

/// Whether the command or shell ended because the guest is rebooting. If so, wait until the VM has
/// restarted, because the agent of the old boot can still answer until then. Return `false` if the
/// guest powers off instead, if a stop begins, or if the agent does not answer in time and the VM
/// has not restarted. Once the agent has announced a reboot, the wait has no time limit: giving up
/// would stop the VM while the guest shuts down.
async fn ended_by_reboot(
    ch: &mut Child,
    addr: &SocketAddr,
    boot: &crate::reboot::Boot,
    stopping: &CancellationToken,
) -> bool {
    let answer = crate::vms::Deadline::in_secs(REBOOT_ANSWER_WAIT.as_secs());
    tokio::select! {
        biased;
        () = stopping.cancelled() => false,
        ended = restarted_after_end(ch, addr, boot, answer) => ended,
    }
}

/// [`ended_by_reboot`] without the check for a stop. Wait until `answer` for the agent to answer.
async fn restarted_after_end(
    ch: &mut Child,
    addr: &SocketAddr,
    boot: &crate::reboot::Boot,
    mut answer: crate::vms::Deadline,
) -> bool {
    use vk_core::status::{RAW_PROBE_BUDGET, get_status_within};
    let mut told = false;
    loop {
        // The probe's error is not `Send`: keep only its text.
        let status = (get_status_within(addr, RAW_PROBE_BUDGET).await).map_err(|e| e.to_string());
        let rebooting = match status {
            Ok(status) if status.rebooting() => Ok(true),
            Ok(_) => {
                let asked = Instant::now();
                let pending = crate::shutdown::reboot_pending(addr).await;
                // Exclude the time spent in `vk-agent reboot-pending` from the reply deadline.
                // A service may delay shutdown long enough to exhaust the deadline, then
                // shutdown may kill the probe before it replies.
                answer = answer.extend(asked.elapsed());
                pending.map_err(|e| format!("{e:#}"))
            }
            Err(e) => Err(e),
        };
        if boot.is_over() {
            return true;
        }
        match rebooting {
            Ok(true) => break,
            Ok(false) => return false,
            Err(_) if !matches!(ch.try_wait(), Ok(None)) => return false,
            Err(e) if answer.passed() => {
                crate::quiet::enote!(
                    "virtkit: the guest's agent does not answer ({e}), and the guest has not \
                     rebooted: treating the command as finished"
                );
                return false;
            }
            Err(_) => {
                if !std::mem::replace(&mut told, true) {
                    crate::quiet::enote!(
                        "virtkit: the guest's agent does not answer; waiting up to {}s to see \
                         whether the guest reboots",
                        answer.left().unwrap_or_default().as_secs()
                    );
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    crate::quiet::enote!("virtkit: the guest is rebooting; waiting for it to restart");
    let still_up = || Ok(ch.try_wait()?.is_none());
    let never = crate::vms::Deadline::NEVER;
    match crate::reboot::wait(boot, &crate::reboot::Guest::Silent, never, still_up).await {
        Ok(_) => true,
        Err(e) => {
            crate::quiet::enote!("virtkit: the guest announced a reboot, but {e:#}");
            false
        }
    }
}

/// Write the SSH `Host` stanzas into the guest's `~/.ssh/config` (0600, dir 0700) so
/// `ssh <alias>` resolves there. The config is piped on the command's stdin into `cat`, and
/// runs as `user` so it lands in the session user's home (both `--ssh-host` and `[dev.ssh]`).
async fn write_guest_ssh_config(addr: &SocketAddr, config: &str, user: Option<&str>) -> Result<()> {
    let cmd = vec![
        "sh".to_string(),
        "-c".into(),
        "umask 077 && mkdir -p ~/.ssh && cat > ~/.ssh/config".into(),
    ];
    let r = crate::guestexec::exec_script(
        addr,
        &cmd,
        config.as_bytes().to_vec(),
        user.map(str::to_string),
        &crate::guestexec::OutputSink::Inherit,
        None,
    )
    .await
    .context("writing ~/.ssh/config in the guest")?;
    match r.code {
        Some(0) | None => Ok(()),
        Some(c) => bail!("writing ~/.ssh/config in the guest failed (exit {c})"),
    }
}

/// Run `argv` in `dir` with `env` added and return its exit status.
/// Match the remote PTY to the local terminal's size and put the local terminal in raw mode.
async fn run_tty(
    addr: &SocketAddr,
    argv: &[String],
    env: Vec<String>,
    dir: Option<String>,
) -> Result<vk_core::messages::CmdResult> {
    use vk_core::messages::{CmdExec, RunMode, Tty};
    let (name, args) = argv
        .split_first()
        .ok_or_else(|| anyhow!("run command is empty"))?;
    let raw = vk_core::status::raw_data(addr).await;
    let (stream, sink) = vk_core::net::connect(addr)
        .await
        .context("connecting to the VM's vk-agent")?;
    let exec = CmdExec {
        name: name.clone(),
        args: args.to_vec(),
        env,
        clear_env: false,
        mode: RunMode::Interactive,
        dir,
        tty: Some(Tty::local()),
        user: None,
        raw,
    };
    vk_core::exec::client::client_run_tty(stream, sink, exec)
        .await
        .map_err(|e| crate::guestexec::StartFailure::from_client(e, name))
}

/// Attach an interactive shell to the guest. Returns when the shell exits, whatever its
/// status — a shell that quits non-zero is not a launch failure.
async fn run_shell(addr: &SocketAddr) -> Result<()> {
    run_tty(addr, &["sh".into(), "-i".into()], Vec::new(), None)
        .await
        .context("interactive guest shell")?;
    Ok(())
}

/// Estimate the Linux boot minimum in MiB as 40 MiB plus 125% of `initramfs` bytes.
/// With vk's kernel, the release agent (8 MiB initramfs) failed at 48M and booted at 50M.
/// The debug agent (45 MiB) failed at 94M and booted at 96M. With too little memory the
/// kernel can panic or reset while unpacking, leaving vk to wait for the boot timeout.
fn min_boot_mib(initramfs: u64) -> u64 {
    40 + ((initramfs * 5 / 4) >> 20)
}

/// Enforce [`min_boot_mib`] for vk's kernel, identified by its modules trailer.
/// Other kernels may need less memory, so only warn.
fn check_boot_mem(spec: &crate::vmm::VmSpec) -> Result<()> {
    let Some(initramfs) = &spec.initramfs else {
        return Ok(());
    };
    let size = std::fs::metadata(initramfs)
        .with_context(|| format!("reading {}", initramfs.display()))?
        .len();
    let need = min_boot_mib(size);
    if parse_mem_mib(&spec.mem).is_none_or(|mib| mib >= need) {
        return Ok(());
    }
    let own_kernel = matches!(crate::kmods::image_span(&spec.kernel), Ok(Some(_)));
    let (mem, size) = (&spec.mem, size >> 20);
    let raise = "raise it (`--mem`, a service's `x-virtkit.mem`, `[build] mem`, \
                 `[executor.vm] mem`)";
    if own_kernel {
        bail!(
            "{mem} of memory is too little to boot: the guest's kernel and its {size} MiB \
             initramfs need at least {need}M, before what it runs — {raise}"
        );
    }
    crate::quiet::enote!(
        "virtkit: warning: {mem} of memory may be too little to boot: vk's kernel would need at \
         least {need}M with this {size} MiB initramfs — if the guest does not come up, {raise}"
    );
    Ok(())
}

pub fn spawn_vmm(
    vmm: &dyn Vmm,
    spec: &crate::vmm::VmSpec,
    prio: crate::prio::Prio,
) -> Result<Child> {
    // Every boot funnels through here, so this is where a nesting request meets the host,
    // whichever spec asked: libkrun would mask VMX/SVM back out, so it would otherwise hand
    // the guest a /dev/kvm that never appears. `vk run` refuses earlier, before the pull,
    // for its own flag.
    if spec.nested && !crate::vmm::host_nesting_enabled() {
        bail!(
            "nested virtualization is not enabled on the host \
             (kvm_intel.nested / kvm_amd.nested)"
        );
    }
    check_boot_mem(spec)?;
    let log = std::fs::File::create(spec.serial_log.with_extension("vmm.log"))?;
    let mut cmd = vmm.command(spec)?;
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // An embedded kernel, unlinked boot media (spec.pass_fds) and verified CD images are
    // CLOEXEC fds addressed as /proc/self/fd/<n>. spec.pass_fds also carries disk locks.
    // Clear CLOEXEC only in the VMM child so exec preserves the fd numbers and locks
    // without passing them to idle helpers.
    let mut fds = spec.pass_fds.clone();
    fds.extend(
        std::iter::once(&spec.kernel)
            .chain(&spec.bios_cdroms)
            .chain(&spec.cdroms)
            .filter_map(|p| {
                p.to_str()?
                    .strip_prefix("/proc/self/fd/")?
                    .parse::<std::os::unix::io::RawFd>()
                    .ok()
            }),
    );
    if !fds.is_empty() {
        use std::os::unix::process::CommandExt;
        // SAFETY: pre_exec runs in the forked child before exec; fcntl(F_SETFD) is
        // async-signal-safe. F_SETFD 0 clears FD_CLOEXEC (the only fd flag).
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    // Where the guest's RAM and its vCPU threads go on a multi-socket host: the placement
    // its caller already chose, or one chosen here against what this process has booted.
    // Before the priority hook only because the two are independent; both run in the forked
    // child.
    let placed = match &spec.numa {
        crate::numa::Numa::Off => None,
        // No ticket, so no `Outstanding`: a caller that chose the node accounts for it
        // itself. The CI supervisor's cross-process ledger outlives this process; a `vk run
        // --numa <node>` is an instruction, not a reservation, so a compose service booted
        // `auto` in the same process does not see the node the primary took — accepted,
        // because pinning by hand opts out of the balancing the accounting is for.
        crate::numa::Numa::Placed(placement) => Some((placement.clone(), None)),
        // A `mem` the VMM's own syntax accepts and this does not leaves the VM unplaced
        // rather than placed against a guess at the one figure that decides whether it fits.
        crate::numa::Numa::Auto => parse_mem_mib(&spec.mem)
            .and_then(|mem_mib| crate::numa::auto_place(spec.cpus, mem_mib))
            .map(|(placement, ticket)| (placement, Some(ticket))),
    };
    if let Some((placement, _)) = &placed {
        placement.apply(&mut cmd);
    }
    // A build stage's guest is the heaviest thing a build runs, and the priority lands on
    // the VMM's vCPU threads with it.
    prio.apply(&mut cmd);
    // Self-reap the VM if virtkit dies before teardown — a leaked VMM is a whole
    // running guest, not just an idle helper (spawn_tied).
    let child = crate::spawn::spawn_tied(cmd).context("spawning the VMM")?;
    if let Some((placement, ticket)) = placed {
        // The node stays claimed for as long as this VMM is alive, so the VMs booted after
        // it are placed knowing what it took. Said out loud only for a placement decided
        // here: one handed down was announced by whoever chose it.
        if let Some(ticket) = ticket {
            ticket.spawned(child.id());
            crate::quiet::enote!("virtkit: NUMA: {}", crate::numa::announce(&placement));
        }
        // The affinity is set in the child's pre_exec, so it is normally in place the instant
        // the VMM exists; a loaded host can still be a beat behind. Re-read a few times while
        // it reads as a miss before concluding the child could not take it — a single early
        // read cried wolf. A placement the child truly could not take is worth a line and
        // nothing more: the VM runs, just unplaced (see numa::Placement::apply for what
        // refuses it).
        let mut took = crate::numa::landed(child.id(), &placement);
        for _ in 0..4 {
            if took != Some(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            took = crate::numa::landed(child.id(), &placement);
        }
        if took == Some(false) {
            eprintln!("virtkit: the VMM did not take its NUMA placement — running unplaced");
        }
    }
    Ok(child)
}

/// `vk reboot --force` (or a `vk reboot` no agent answers) SIGUSR1s the managing `vk run`:
/// forward it to the VMM keeper `keeper`, which hard-resets the guest and relaunches it in
/// place. The keeper pid is stable across reboots, so one forwarder covers the whole run.
pub fn forward_hard_resets(keeper: &Child) {
    let Ok(keeper_pid) = i32::try_from(keeper.id()) else {
        return;
    };
    tokio::spawn(async move {
        let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        else {
            return;
        };
        while sig.recv().await.is_some() {
            // SAFETY: kill(2) with a plain signal number; worst case ESRCH if the pid is gone.
            unsafe { libc::kill(keeper_pid, libc::SIGUSR1) };
        }
    });
}

/// Report a VMM exit during boot with guest serial and VMM stdout/stderr tails.
pub fn boot_failure(console: &Path, status: std::process::ExitStatus) -> String {
    format!(
        "libkrun exited during boot ({status})\n{}",
        vmm_output(console)
    )
}

/// Report a VMM failure at any point of the guest's life, with the output [`boot_failure`]
/// shows. A full host disk can keep the VMM from logging that its last flush failed, so the
/// text names that cause.
pub fn vmm_failure(console: &Path, status: std::process::ExitStatus) -> String {
    format!(
        "the VMM ended with {status}; if the guest was powering off, the host may not have \
         stored its last disk writes\n{}",
        vmm_output(console)
    )
}

/// Guest serial and VMM stdout/stderr tails. The VMM log (`console.vmm.log` for `console.log`)
/// has libkrun's abort reason.
fn vmm_output(console: &Path) -> String {
    let vmm_log = console.with_extension("vmm.log");
    // Read once for both the tail and the complaints to avoid rereading a large guest log
    // when reporting a boot failure.
    let console_text = read_lossy(console);
    let serial = tail_of(&console_text, 20);
    let vmm_out = tail(&vmm_log, 20);
    // What the agent and kernel complained about, first: a boot usually fails on one
    // WARN/ERROR line that the last twenty lines of console may have scrolled past.
    let (complaints, dropped) = crate::consolelog::problems(&console_text);
    let problems = if complaints.is_empty() {
        String::new()
    } else {
        let more = if dropped == 0 {
            String::new()
        } else {
            format!("… and {dropped} earlier\n")
        };
        format!(
            "--- agent/kernel problems ---\n{more}{}\n",
            complaints.join("\n")
        )
    };
    // A silent death means the guest never brought its console up — almost always a
    // boot-medium/resource problem rather than a VMM one; say so instead of showing
    // two empty tails.
    let hint = if serial.is_empty() && vmm_out.is_empty() {
        "\n(no output at all: the guest died before its console initialised — \
         e.g. too little --mem for the kernel or boot medium)"
    } else {
        ""
    };
    format!(
        "{problems}--- serial ({}) ---\n{}\n--- vmm ({}) ---\n{}{hint}",
        console.display(),
        serial,
        vmm_log.display(),
        vmm_out,
    )
}

pub use crate::vmm::parse_mem_mib;

/// Guest serial console filename within its state directory, shared by the VMM writers
/// and `vk logs`.
pub const CONSOLE_LOG: &str = "console.log";
/// The VMM's own log beside it.
pub const VMM_LOG: &str = "console.vmm.log";
/// The run LAN switch's log.
pub const SWITCH_LOG: &str = "switch.log";
/// The primary's root image in its state directory, with its config sidecar.
pub const ROOT_IMAGE: &str = "root.qcow2";
pub const ROOT_IMAGE_CONFIG: &str = "root.qcow2.json";

pub fn tail(path: &Path, lines: usize) -> String {
    tail_of(&read_lossy(path), lines)
}

/// Read a log as text, or return an empty string on read failure. Replace invalid UTF-8
/// so a non-text byte from the guest or VMM does not discard the whole tail.
fn read_lossy(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

fn tail_of(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// A long-lived guest for one build stage: the stage's rw qcow2 image is booted once
/// directly (with egress via a `vk switch`), and every `RUN` of the stage execs
/// into it — no per-`RUN` reboot. [`VmSession::capture`] copies the current state to a
/// consistent qcow2 (for the instruction cache) and [`VmSession::finish`] shuts down
/// cleanly; the guest's writes are already in the stage image, so there is no commit.
/// A checkpoint's mutated clusters drained from the block device, split by last operation:
/// `(written, discarded)` byte ranges — written clusters to read and push, discarded ones to
/// represent as holes.
pub type DrainedDirty = (Vec<(u64, u64)>, Vec<(u64, u64)>);

/// [`VmSession::drain_dirty`] returns this error when the VMM reports a lost write or a
/// failed stage disk. A full host filesystem can leave the image incomplete even when the
/// guest step succeeds. Caching the stage would carry that loss into later builds.
#[derive(Debug)]
pub struct LostGuestWrite {
    pub image: PathBuf,
}

/// libkrun sends this reserved count in place of both range blocks after a lost write or
/// disk failure.
const LOST_WRITE_REPLY: u32 = u32::MAX;

impl std::fmt::Display for LostGuestWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "virtkit could not write some of the build's data to the stage image {} (a full \
             host filesystem, or a failed disk: see the VMM log): the stage is incomplete",
            self.image.display()
        )
    }
}

impl std::error::Error for LostGuestWrite {}

/// Read a DRAIN reply (see [`VmSession::drain_dirty`]) from `conn`; `image` names the stage
/// image in a [`LostGuestWrite`].
fn read_drain_reply(conn: &mut impl std::io::Read, image: &Path) -> Result<DrainedDirty> {
    // Two blocks back to back: written ranges, then discarded ranges. Each is `u32 count`
    // then `count × (u64 offset, u64 len)` little-endian.
    let mut read_block = |label: &str| -> Result<Vec<(u64, u64)>> {
        let mut count = [0u8; 4];
        conn.read_exact(&mut count)
            .with_context(|| format!("dirty-control: read {label} range count"))?;
        let count = u32::from_le_bytes(count);
        if count == LOST_WRITE_REPLY {
            return Err(anyhow::Error::new(LostGuestWrite {
                image: image.to_path_buf(),
            }));
        }
        let count = count as usize;
        // The peer is the trusted in-process VMM child, but a stray count would size the read
        // buffer directly — reject an implausible one rather than pre-allocate up to ~64 GiB.
        // Ranges are coalesced 64 KiB clusters, so it takes an image of over 2 TiB with every
        // other cluster dirty to pass this cap.
        const MAX_DIRTY_RANGES: usize = 16 * 1024 * 1024;
        ensure!(
            count <= MAX_DIRTY_RANGES,
            "dirty-control: implausible {label} range count {count} (> {MAX_DIRTY_RANGES})",
        );
        let mut buf = vec![0u8; count * 16];
        conn.read_exact(&mut buf)
            .with_context(|| format!("dirty-control: read {label} ranges"))?;
        let mut ranges = Vec::with_capacity(count);
        for c in buf.as_chunks::<16>().0 {
            let off = u64::from_le_bytes(c[..8].try_into().unwrap());
            let len = u64::from_le_bytes(c[8..16].try_into().unwrap());
            ranges.push((off, len));
        }
        Ok(ranges)
    };
    let written = read_block("written")?;
    let discarded = read_block("discarded")?;
    Ok((written, discarded))
}

pub struct VmSession {
    ch: Child,
    addr: SocketAddr,
    /// the stage's rw qcow2 image, booted directly — the guest's writes land in it, so it
    /// IS the stage's result (no separate boot overlay to commit back).
    image: PathBuf,
    switch: Option<Child>,
    work: PathBuf,
    /// Guest device of the ephemeral `--mount=from=scratch` disk (e.g. `/dev/vde`), when one
    /// was attached; `None` = this guest has no writable scratch disk. The executor mounts it
    /// on demand for a `RUN --mount=type=bind,from=scratch,rw` step.
    scratch_dev: Option<String>,
    /// Unix socket the stage overlay's dirty-drain control listener serves on.
    /// `drain_dirty` and `flush_disk` connect here.
    dirty_socket: PathBuf,
    /// build-wide cancellation: when the parallel driver aborts a build (a stage failed),
    /// a RUN still executing in this guest is interrupted rather than run to completion.
    /// `None` outside the parallel build (a plain `vk run`).
    cancel: Option<CancellationToken>,
    /// Whether the guest shutdown steps have run, preventing [`Self::finish`] from repeating
    /// work performed by an earlier [`Self::quiesce_for_shutdown`] call.
    shutdown_quiesced: bool,
}

/// Guest mountpoint of the build-context virtiofs share (for `COPY` from the context).
pub const CONTEXT_MOUNT: &str = "/run/virtkit-context";

/// Every host id, shown to the guest as root: a context's owners are those of whoever
/// checked it out, and a build sees them as Docker does, root's.
const CONTEXT_OWNERS: &str = "squash-host:0:0:4294967295";

/// Permission bits that a build never sees on the files of its context: group and other write.
/// Git does not record these bits, so in a checkout they depend on the umask. Hide the same bits
/// in the cache key and in the guest. If only the key left them out, a build could get a cached
/// layer with the modes of another checkout.
pub const CONTEXT_HIDDEN_MODE: u32 = 0o022;

/// Share the stage's build context read-only over virtio-fs. Hide files excluded by
/// `.dockerignore`.
fn context_share(ctx: &Path) -> Result<crate::vmm::FsShare> {
    Ok(crate::vmm::FsShare {
        tag: "context".into(),
        host_dir: ctx.to_path_buf(),
        read_only: true,
        // Build stages are left out, as they are for reclaim: a stage guest reads the
        // context once and dies, so the window would be paid for and never reused.
        dax: None,
        uid_map: vec![CONTEXT_OWNERS.into()],
        gid_map: vec![CONTEXT_OWNERS.into()],
        hidden_mode: CONTEXT_HIDDEN_MODE,
        ignore: vk_core::dockerignore::Patterns::load(ctx)?,
        cache: crate::vmm::ShareCache::Auto,
    })
}

/// A run switch's egress policy, as [`spawn_vm_switch`] takes it. With `file` set, the
/// lists are empty and `restrict` is false.
struct SwitchEgress<'a> {
    /// The allowlist passed once, fixed for the switch's life.
    allow_ip: &'a [String],
    allow_name: &'a [String],
    /// Whether the lists restrict even when empty.
    restrict: bool,
    /// The file the switch follows instead of the lists.
    file: Option<&'a Path>,
}

/// Unrestricted without [`RunArgs::egress_allow`]; otherwise restricted to its lists
/// or [`RunArgs::egress_file`], written here before the switch reads it.
fn switch_egress(args: &RunArgs) -> Result<SwitchEgress<'_>> {
    let file = match (&args.egress_allow, &args.egress_file) {
        (Some(allow), Some(path)) => {
            allow
                .write(path)
                .with_context(|| format!("writing the egress allowlist {}", path.display()))?;
            Some(path.as_path())
        }
        _ => None,
    };
    let (allow_ip, allow_name) = match (&args.egress_allow, file) {
        (Some(allow), None) => (allow.allow_ip.as_slice(), allow.allow_name.as_slice()),
        _ => (&[][..], &[][..]),
    };
    Ok(SwitchEgress {
        allow_ip,
        allow_name,
        // An allowlist, even an empty one, is restricted: `vk dev`'s `egress = "restricted"`
        // with no names, or `vk run --egress-restrict` alone, denies everything rather than
        // nothing. A followed file needs no flag: the switch always reads an `EgressFile` as
        // restricted.
        restrict: args.egress_allow.is_some() && file.is_none(),
        file,
    })
}

/// Spawn a `vk switch` giving one VM a userspace LAN + egress over `vsock` (DHCP +
/// DNS + transparent proxy, unrestricted). Returns the switch child and how the guest
/// attaches to it (its NICs or vsock bridges, plus the agent's cmdline fragment). Waits for
/// the switch to bind.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_vm_switch(
    vsock: &Path,
    work: &Path,
    net_port: u32,
    allow_ip: &[String],
    allow_name: &[String],
    extra_listen: &[(PathBuf, std::net::Ipv4Addr, u32)],
    // Addresses for the primary VM's own NICs after eth0 (`--nics`, or a `--primary`
    // service's `x-virtkit.nics`). Each becomes another switch port on the primary's vsock,
    // and they ride out on the cmdline fragment so the guest numbers them the same way.
    primary_extra_ips: &[std::net::Ipv4Addr],
    hosts: &[(String, String)],
    reservations: &[(String, String)],
    // Addresses leased without a router or resolver: the switch ports of tap guests.
    unrouted: &[std::net::Ipv4Addr],
    registry_proxy: Option<(std::net::Ipv4Addr, crate::regproxy::ProxySocket)>,
    audit_log: Option<PathBuf>,
    // Where this switch publishes what it forwarded, for the phase's resource line. A build
    // passes its shared scratch, so every stage's switch appends to the one file the build
    // reads at the end; a run passes its own work dir.
    bytes_log: Option<PathBuf>,
    // A placed job's build stage: record its denials, attributed. `None` for every other switch.
    record: Option<&StageRecord>,
    // Force allowlist mode even with empty lists (deny-all) — the CI build phase sets this
    // for a job's own filter, and a run for `vk dev`'s `egress = "restricted"`.
    restrict: bool,
    // A CI job's build stage: the node's `[egress.build]` cap, checked before the lists above.
    cap: Option<&crate::switch::Cap>,
    // A build stage's own layer, what its Dockerfile declares, checked after the lists above.
    declared: Option<&crate::switch::Cap>,
    // Follow this `EgressFile` for the default policy instead of the lists above.
    egress_file: Option<&Path>,
    // Whether the VM this switch serves is a build stage (its downloads are the build's).
    prio: crate::prio::Prio,
) -> Result<(Child, crate::vmm::SwitchAttach)> {
    let (gw, prefix, guest_ip) = crate::net::switch_addrs(RUN_SUBNET)?;
    // Bind every primary NIC to its assigned address and the shared primary VM id.
    let mut all_listen = vec![(
        vk_core::net::hybrid_socket(vsock, net_port),
        guest_ip,
        PRIMARY_VM,
    )];
    // One more port per NIC after the primary's eth0, on `net_port` + the interface index —
    // the same numbering the guest bridges over, and the same per-MAC reservation siblings
    // get, so an image running its own DHCP client on one lands on its assigned address.
    let mut reservations = reservations.to_vec();
    // Reserve eth0 by its attach-assigned MAC so an `--init image` guest's DHCP client
    // receives the run-assigned address, not a pool lease. Extra NICs follow below.
    reservations.push((crate::units::mac_for_ip(guest_ip), guest_ip.to_string()));
    for (i, extra) in primary_extra_ips.iter().enumerate() {
        let port = net_port + i as u32 + 1;
        all_listen.push((vk_core::net::hybrid_socket(vsock, port), *extra, PRIMARY_VM));
        reservations.push((crate::units::mac_for_ip(*extra), extra.to_string()));
    }
    all_listen.extend(extra_listen.iter().cloned());
    let vm_names = match record.and_then(|r| r.source.as_ref()) {
        Some(source) => all_listen
            .iter()
            .map(|(_, ip, _)| (*ip, source.clone()))
            .collect(),
        None => Vec::new(),
    };
    let child = crate::switch::spawn(&crate::switch::Spawn {
        listen: all_listen,
        gateway: gw,
        prefix,
        hosts: hosts.to_vec(),
        reservations,
        unrouted: unrouted.to_vec(),
        allow_ip: allow_ip.to_vec(),
        allow_name: allow_name.to_vec(),
        restrict,
        egress_file: egress_file.map(Path::to_path_buf),
        // The node's dry-run is run-phase CI only (vm.rs): dev `vk run` and every build phase
        // enforce. A placed job's build stage has the hub's dry-run rules in `hub`.
        dry_run: false,
        // Per-service egress overrides are a CI feature (from a service's `variables:`);
        // dev `vk run --compose` siblings share the run policy.
        per_source: Vec::new(),
        // A CI job's build stage checks its node's cap and its own filter apart; dev `vk run`
        // has no cap. A placed job's names the service whose image it builds.
        cap: cap.cloned(),
        declared: declared.cloned(),
        vm_names,
        // A placed job's build stage enforces the hub's build-phase layer too.
        hub: record.and_then(|r| r.hub.clone()),
        // A placed job's build stage records within a bound: its guest chooses how much.
        record_limit: record.map(|_| crate::egress_report::RECORD_LIMIT),
        registry_proxy,
        log: work.join(SWITCH_LOG),
        // Dev `vk run` has no gitlab job trace to surface denials into; the switch's own
        // log (eprintln) is enough interactively. A placed job's build records them for its
        // report.
        denied_log: record.map(|r| r.denied_log.clone()),
        // Audit mode (`--audit-egress` / `--build-audit-egress`) records every external
        // domain the guest resolves; the caller prints the summary when the run/build ends.
        audit_log,
        // What the switch forwarded, for the phase's own resource line — into whichever
        // channel the caller reads at the end.
        bytes_log,
        prio,
    })?;
    // eth0 first, then the NICs after it, in the order the switch ports were bound above.
    let mut addrs = vec![guest_ip];
    addrs.extend_from_slice(primary_extra_ips);
    let attach = crate::vmm::switch_attach(vsock, net_port, &addrs, prefix, gw);
    Ok((child, attach))
}

/// What a placed job's build-stage switch needs to record the denials it makes for the job's
/// report (see `build::EgressRecord`): where, and the service whose image it builds (`None`
/// for the job's own); and the hub's layer it enforces.
#[derive(Clone, Debug)]
pub struct StageRecord {
    pub denied_log: PathBuf,
    pub source: Option<String>,
    pub hub: Option<crate::switch::HubLayer>,
}

/// The disk format of a stage image, by extension: forked stages are `.qcow2` (a
/// copy-on-write overlay over their parent), bases are raw `.ext4`, and (lazy restore) a
/// cached base can be a `.vk_ro_img` chunk view.
pub fn disk_format(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("qcow2") => "qcow2",
        Some("vk_ro_img") => "vk_lazy",
        _ => "raw",
    }
}

/// Spare capacity of a build guest's ephemeral scratch disks (blocks of 4 KiB). Sparse, so
/// the generous ceiling costs nothing until written; it just has to comfortably hold a
/// toolchain unpack (rust is ~2.5 GiB) or a big `./configure` tree.
const SCRATCH_DISK_FREE_BLOCKS: u64 = 32 * 1024 * 1024 * 1024 / 4096;

/// A fresh, empty, sparse ext4 next to `image`, tagged by `role` (`tmpdisk`/`scratchdisk`)
/// so a guest's `/tmp` disk and its `--mount=from=scratch` disk don't collide. Both are
/// ephemeral devices, never part of a stage snapshot; the caller removes them.
fn build_empty_disk(image: &Path, role: &str) -> Result<PathBuf> {
    let stem = image.file_stem().and_then(|s| s.to_str()).unwrap_or("disk");
    let backing = image.with_file_name(format!("{stem}.{role}.ext4"));
    crate::ext4::build_empty(&backing, SCRATCH_DISK_FREE_BLOCKS)
        .with_context(|| format!("creating the {role} disk {}", backing.display()))?;
    Ok(backing)
}

/// The ephemeral disk backing a build guest's `/tmp` (the default; off under `--build-tmp-tmpfs`).
pub fn build_tmp_disk(image: &Path) -> Result<PathBuf> {
    build_empty_disk(image, "tmpdisk")
}

/// The ephemeral disk backing a stage's `RUN --mount=type=bind,from=scratch,rw` targets.
pub fn build_scratch_disk(image: &Path) -> Result<PathBuf> {
    build_empty_disk(image, "scratchdisk")
}

/// The kernel cmdline every build stage guest boots with.
///
/// The kernel runs the initramfs `/init` (the agent); it then pivots into the ext4 named by
/// `VIRTKIT_PIVOT`. No `init=`/`root=` for the kernel to mount — the agent does. The net,
/// virtio-fs and vsock fragments are appended by the caller as it provisions each.
///
/// `VIRTKIT_BUILD=1` keeps the agent from writing `/etc/hosts` and `/etc/resolv.conf` at boot,
/// where they would end up in the image: a `RUN` step gets them from `vk-agent step-etc`.
///
/// `VIRTKIT_MEMMARK=1` is limited to build guests, whose marks are read before source-batch
/// reboots and at stage end. It is also why no `VIRTKIT_RECLAIM` rides here: trimming raises
/// `MemAvailable`, which is the very thing the mark measures against, and a stage guest is
/// torn down at the end of the stage anyway.
fn build_guest_cmdline(tmp_dev: Option<&str>, image_kernel: bool) -> String {
    let mut cmdline = format!(
        "console=ttyS0 rdinit=/init VIRTKIT_PIVOT=/dev/vda \
         VIRTKIT_HOSTNAME=vm VIRTKIT_VSOCK_PORT={VSOCK_PORT} VIRTKIT_BUILD=1 VIRTKIT_MEMMARK=1"
    );
    if let Some(dev) = tmp_dev {
        cmdline.push_str(&format!(" VIRTKIT_TMP_DEV=/dev/{dev}"));
    }
    // --kernel=image: a modular image kernel has no early hvc0 (console stays on ttyS0)
    // and the preinit reads this to insmod the ride-along modules before the pivot.
    if image_kernel {
        cmdline.push_str(" VIRTKIT_KERNEL=image");
    }
    cmdline
}

/// Boot a stage guest on `image` (a rw qcow2, written in place) and wait for the in-guest
/// agent. Unless `net` is `None`, a `vk switch` gives egress (DHCP + DNS + transparent
/// proxy), restricted to `net`'s allowlist if it has one.
#[allow(clippy::too_many_arguments)]
pub async fn boot_session(
    kernel: &Path,
    agent: &Path,
    image: &Path,
    net: &crate::build::BuildNet,
    // The stage's own layer on top of `net` (see `BuildNet::declared`).
    declared: Option<&crate::switch::Cap>,
    cpus: u32,
    mem: &str,
    boot_timeout_secs: u64,
    sources: &[PathBuf],
    // The directories held for the `.vk_ro_img` views `image` and `sources` read.
    chunk_dirs: vk_ro_img::ChunkDirs,
    context: Option<&Path>,
    // `Some` → attach this caller-owned ext4 as a disk-backed /tmp scratch (the default; off
    // under --build-tmp-tmpfs); `None` → a RAM tmpfs /tmp (no device attached, no
    // VIRTKIT_TMP_DEV). The caller owns the disk's lifecycle: it is reused across a stage's
    // source-batch reboots and removed at stage_end, so it never enters the stage snapshot.
    tmp_disk: Option<&Path>,
    // `Some` → attach this caller-owned empty ext4 as the writable scratch disk backing
    // `RUN --mount=type=bind,from=scratch,rw` targets; its guest device is recorded on the
    // returned `VmSession`. Same ephemeral, caller-owned lifecycle as `tmp_disk`.
    scratch_disk: Option<&Path>,
    // `Some((kernel, initramfs))` → `FROM --kernel=image`: boot the stage's RUNs on this
    // extracted image kernel + fullvm preinit initramfs (agent + modules) instead of the
    // pinned build kernel + the plain agent initramfs. `None` = the normal build boot.
    image_kernel: Option<(&Path, &Path)>,
    // `Some(path)` → `vk build --disk`: attach this caller-owned raw disk read-write right
    // after the rootfs, so it is always `/dev/vdb` for the stage's RUNs (sources follow at
    // `vdc`+). Not snapshotted; the caller owns its lifecycle.
    out_disk: Option<&Path>,
    // `Some(path)` → audit mode (`--build-audit-egress`): the build's switch appends every
    // external domain a `RUN` step resolves here (a channel shared across the build's stages),
    // for the post-build "domains contacted" summary. `None` = no audit.
    audit_log: Option<&Path>,
    // `Some(path)` → the build's byte channel (`<scratch>/net.bytes`), shared across its
    // stages the way the audit channel is: each stage's switch appends what it forwarded, and
    // the build sums them into its resource line. `None` = nothing reads it, so nothing counts.
    bytes_log: Option<&Path>,
    // `Some` → a placed job's build: the switch records its denials, attributed (see
    // `StageRecord`).
    record: Option<&StageRecord>,
    cancel: Option<CancellationToken>,
    timings: &Timings,
) -> Result<VmSession> {
    let t_boot = Instant::now();
    let stem = image.file_stem().and_then(|s| s.to_str()).unwrap_or("disk");
    let work = private_session_dir(&std::env::temp_dir(), stem)?;
    // The agent boots as PID 1 from a minimal initramfs (just `/init`), then pivots into
    // the ext4 root below — so the agent is never written into the built image. It is an
    // unlinked scratch fd: `_cpio` keeps it open until the VMM child
    // (which inherits the fd via pass_fds below) has spawned, i.e. past spawn_vmm.
    let mut pass_fds: Vec<i32> = Vec::new();
    let mut _cpio: Option<crate::scratch::ScratchFile> = None;
    let cpio = if let Some((_, initramfs)) = image_kernel {
        // --kernel=image: fullvm already built the preinit initramfs (agent as /init +
        // the boot-critical modules) from the image; use it as-is.
        initramfs.to_path_buf()
    } else {
        let s = crate::scratch::scratch(&work, "initramfs.cpio")?;
        let path = s.path.clone();
        pass_fds.push(s.fd());
        _cpio = Some(s);
        path
    };
    if image_kernel.is_none() {
        let t_ir = Instant::now();
        crate::initramfs::build_agent_initramfs(agent, &cpio)?;
        timings.probe("boot.initramfs", t_ir.elapsed());
    }
    // Boot the stage's rw qcow2 image directly: it is a CoW overlay over its backing (the
    // base ext4 or the parent stage), so the guest's writes accumulate into it and it
    // becomes the stage's result — no separate boot overlay, no commit. (A raw-rw disk
    // does not present as /dev/vda, which is why every stage image is a qcow2.)
    // Dirty-block tracking for the O(delta) checkpoint capture: the writable stage overlay
    // serves a drain protocol on this socket. `drain_dirty` connects here at each
    // commit. The socket lives in the per-session work dir, out of the guest's reach.
    let dirty_socket = work.join("dirty.sock");
    let overlay =
        crate::vmm::Disk::overlay(image.to_path_buf()).with_dirty_control(dirty_socket.clone());
    let mut disks: Vec<crate::vmm::Disk> = vec![overlay];
    // `vk build --disk`: the caller-owned target disk, attached read-write immediately after
    // the rootfs so it is always /dev/vdb for the stage's RUNs (before the sources below).
    // Raw + not snapshotted; the RUNs' writes to it are the build artifact.
    if let Some(p) = out_disk {
        disks.push(crate::vmm::Disk::raw(p.to_path_buf(), false));
    }
    // Source stages for COPY --from / RUN --mount=from, attached read-only as the next
    // virtio-blk disks (vdb, vdc, … in order) for the guest to mount and read. A forked
    // source is a qcow2 over its parent (its backing chain is resolved); a base source is
    // a plain raw ext4, or (lazy restore) a `.vk_ro_img` chunk view.
    for src in sources {
        let format = match disk_format(src) {
            "qcow2" => crate::vmm::DiskFormat::Qcow2,
            "vk_lazy" => crate::vmm::DiskFormat::VkLazyChunks,
            _ => crate::vmm::DiskFormat::Raw,
        };
        disks.push(crate::vmm::Disk {
            path: src.clone(),
            format,
            readonly: true,
            dirty_control_socket: None,
            sync: crate::vmm::DiskSync::Full,
        });
    }
    // Disk-backed /tmp for the build guest (the default; off under --build-tmp-tmpfs): a sparse
    // ext4 on its own virtio-blk device, so a stage's RUN steps can extract gigabytes to /tmp
    // without the ½·RAM cap of a tmpfs — yet, being a separate device, it never enters the stage
    // snapshot (no cache churn). The caller owns the disk's lifecycle (a batched build reuses
    // one disk so /tmp survives the source-subset reboots, and removes it at stage_end).
    // `None` = a RAM tmpfs /tmp: the agent falls back to tmpfs when VIRTKIT_TMP_DEV is absent,
    // so we simply attach no device and set no cmdline var.
    let tmp_dev = tmp_disk.map(|path| {
        let dev = crate::build::vd_name(disks.len());
        // Scratch that never enters a snapshot: a guest reboot keeps it (the host page cache
        // does), a host crash loses only a build in progress, so no FLUSH is offered.
        disks.push(crate::vmm::Disk {
            path: path.to_path_buf(),
            format: crate::vmm::DiskFormat::Raw,
            readonly: false,
            dirty_control_socket: None,
            sync: crate::vmm::DiskSync::None,
        });
        dev
    });
    // Writable scratch disk for `RUN --mount=type=bind,from=scratch,rw`: an empty rw ext4 on
    // its own device, mounted on demand by the executor at the mount target. Ephemeral and
    // never snapshotted, exactly like the /tmp disk. The device name is recorded on the
    // session so the executor knows where to mount it.
    let scratch_dev = scratch_disk.map(|path| {
        let dev = crate::build::vd_name(disks.len());
        disks.push(crate::vmm::Disk {
            path: path.to_path_buf(),
            format: crate::vmm::DiskFormat::Raw,
            readonly: false,
            dirty_control_socket: None,
            sync: crate::vmm::DiskSync::None,
        });
        format!("/dev/{dev}")
    });
    let mut cmdline = build_guest_cmdline(tmp_dev.as_deref(), image_kernel.is_some());
    let vsock = work.join("vsock.sock");
    let console = work.join(CONSOLE_LOG);

    // Build context for COPY from the context: served read-only over virtiofs and
    // mounted by the agent at CONTEXT_MOUNT (it reads VIRTKIT_VIRTIOFS at boot).
    let mut shares: Vec<crate::vmm::FsShare> = Vec::new();
    if let Some(ctx) = context {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS=context:{CONTEXT_MOUNT}"));
        shares.push(context_share(ctx)?);
    }

    let mut switch: Option<Child> = None;
    let mut net_attach: Option<crate::vmm::SwitchAttach> = None;
    let net_on = !matches!(net, crate::build::BuildNet::None);
    if net_on {
        let (allow_ip, allow_name, restrict) = net.switch_policy();
        let (child, attach) = spawn_vm_switch(
            &vsock,
            &work,
            NET_VSOCK_PORT,
            allow_ip,
            allow_name,
            &[],
            // A build stage guest is one NIC: nothing declares otherwise, and a RUN step
            // has no interface layout to satisfy.
            &[],
            &[],
            &[],
            &[],
            None,
            audit_log.map(Path::to_path_buf),
            bytes_log.map(Path::to_path_buf),
            record,
            restrict,
            net.cap(),
            declared,
            None,
            crate::prio::Prio::Build,
        )
        .await?;
        switch = Some(child);
        cmdline.push_str(&attach.cmdline);
        net_attach = Some(attach);
    }

    let vsock_ports = vec![crate::vmm::VsockPort::exec(&vsock, VSOCK_PORT)];
    let nics = net_attach.map(|attach| attach.nics).unwrap_or_default();
    // --kernel=image boots the extracted image kernel; otherwise the pinned build kernel.
    let boot_kernel = image_kernel.map(|(k, _)| k).unwrap_or(kernel);
    let spec = crate::vmm::VmSpec {
        kernel: boot_kernel.to_path_buf(),
        cmdline,
        disks,
        initramfs: Some(cpio),
        shares,
        vsock_ports,
        cpus,
        mem: mem.to_string(),
        net: crate::vmm::Net::None,
        // The switch NIC (libkrun): a PCI slot MAX_SOURCE_DISKS accounts for.
        nics,
        // A stage's RUN can free a lot at once (a package cache, an unpacked tree):
        // report those pages back rather than hold the guest's peak until poweroff.
        // The PCI slot this spends is already counted into MAX_SOURCE_DISKS.
        balloon: true,
        balloon_sizing: false,
        serial_log: console.clone(),
        // build stages boot the pinned kernel (hvc0), never a BYO serial-only kernel.
        console_serial: false,
        pmu: false,
        nested: false,
        pass_fds,
        chunk_dirs,
        chunk_fds: Vec::new(),
        // `stem` is the stage ext4's name — the closest identity this build VM has.
        proc_name: crate::vmm::resolve_proc_name(stem),
        // A build stage VM ends on a guest reset rather than rebooting in place.
        reboot: false,
        numa: crate::numa::Numa::Auto,
        guest_agent: None,
        rng: true,
        hyperv: false,
        vm_generation_id: None,
        system_uuid: None,
        system_serial: None,
        uefi_vars: None,
        tpm_state: None,
        usb: Vec::new(),
        serial_input: None,
        control: crate::vmm::vm_control_socket(&work),
        restore_from: None,
        boot_disk: None,
        bios: false,
        bios_cdroms: Vec::new(),
        bios_cdroms_kept: false,
        bios_nt5: false,
        display: None,
        cdroms: Vec::new(),
    };
    let vmm = crate::vmm::selected();
    let addr = crate::vmm::exec_addr(&vsock, VSOCK_PORT);
    let t_spawn = Instant::now();
    let mut ch = spawn_vmm(vmm.as_ref(), &spec, crate::prio::Prio::Build)?;
    timings.probe("boot.spawn", t_spawn.elapsed());
    let t_wait = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(boot_timeout_secs);
    loop {
        if let Some(status) = ch.try_wait()? {
            bail!("{}", boot_failure(&console, status));
        }
        if vk_core::status::get_status_within(&addr, vk_core::status::BOOT_PROBE_BUDGET)
            .await
            .is_ok()
        {
            break;
        }
        let cancelled = cancel.as_ref().is_some_and(|c| c.is_cancelled());
        if cancelled || Instant::now() >= deadline {
            let _ = ch.kill();
            let _ = ch.wait();
            if let Some(c) = switch.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
            ensure!(!cancelled, "stopped while its VM was booting");
            bail!(
                "VM not ready after {boot_timeout_secs}s\n{}",
                tail(&console, 20)
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    timings.probe("boot.wait", t_wait.elapsed());
    timings.probe("boot.session", t_boot.elapsed());
    Ok(VmSession {
        ch,
        addr,
        image: image.to_path_buf(),
        switch,
        work: work.keep(),
        scratch_dev,
        dirty_socket,
        cancel,
        shutdown_quiesced: false,
    })
}

impl VmSession {
    /// Guest device of this session's writable scratch disk, if one was attached at boot.
    pub fn scratch_dev(&self) -> Option<&str> {
        self.scratch_dev.as_deref()
    }

    /// Run `command` (optionally as `user`) in the live guest, relaying its output through
    /// `sink`; returns its exit code, 128 + the signal's number for a killed command.
    pub async fn exec(
        &self,
        command: &[String],
        user: Option<String>,
        sink: &crate::guestexec::OutputSink,
    ) -> Result<i32> {
        self.exec_env(command, Vec::new(), None, user, sink).await
    }

    /// [`VmSession::exec`], with `env` (`NAME=value` entries) added to the command's
    /// environment, in `dir` (the agent's default when `None`).
    pub async fn exec_env(
        &self,
        command: &[String],
        env: Vec<String>,
        dir: Option<String>,
        user: Option<String>,
        sink: &crate::guestexec::OutputSink,
    ) -> Result<i32> {
        let r = crate::guestexec::exec_in(
            &self.addr,
            command,
            env,
            dir,
            Vec::new(),
            user,
            sink,
            self.cancel.as_ref(),
        )
        .await
        .context("running the command in the guest")?;
        session_exit_code(&r)
    }

    /// Fetch this stage guest's OOM kills through the session so cancellation also stops the
    /// diagnostic.
    pub async fn oomkills(&self) -> Option<Vec<crate::oomkills::Kill>> {
        crate::oomkills::fetch(&self.addr, self.cancel.as_ref()).await
    }

    /// OOM kills since this stage guest booted. See [`crate::oomkills::count`].
    pub async fn oom_count(&self) -> Option<u64> {
        crate::oomkills::count(&self.addr, self.cancel.as_ref()).await
    }

    /// Run a guest command (as root) and report whether it exited 0 — for best-effort
    /// quiesce helpers where a missing binary or non-zero exit just means "fall back".
    async fn guest_ok(&self, argv: &[&str]) -> bool {
        let cmd: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        matches!(
            crate::guestexec::exec_script(
                &self.addr,
                &cmd,
                Vec::new(),
                None,
                &crate::guestexec::OutputSink::Inherit,
                None,
            )
            .await,
            Ok(r) if r.code == Some(0)
        )
    }

    /// Quiesce the guest fs so the live image is a consistent point-in-time source: `fsfreeze`
    /// (flushes + marks the ext4 clean) when the guest supports it, else a plain `sync`.
    /// Returns whether the freeze took (so [`Self::thaw`] knows to unfreeze). The freeze MUST
    /// be paired with `thaw` even on error, or the guest hangs.
    pub async fn freeze(&self) -> bool {
        let frozen = self.guest_ok(&[GUEST_AGENT, "fsfreeze", "-f", "/"]).await;
        if !frozen {
            let _ = crate::guestexec::exec_script(
                &self.addr,
                &["sync".to_string()],
                Vec::new(),
                None,
                &crate::guestexec::OutputSink::Inherit,
                None,
            )
            .await;
        }
        frozen
    }

    /// Discard the guest fs's free blocks (`vk-agent fstrim /`) so a following checkpoint's
    /// allocation map lists only live data — blocks freed by files written and deleted since
    /// the last checkpoint are released and never enter the delta. Best-effort: a fs/backend
    /// without discard support just keeps them (a larger, still-correct delta). Run before the
    /// freeze — a frozen fs rejects the discard.
    pub async fn trim(&self) {
        let _ = self.guest_ok(&[GUEST_AGENT, "fstrim", "/"]).await;
    }

    /// Undo a [`Self::freeze`]; `frozen` is that call's return.
    pub async fn thaw(&self, frozen: bool) {
        if frozen {
            let _ = self.guest_ok(&[GUEST_AGENT, "fsfreeze", "-u", "/"]).await;
        }
    }

    /// The live stage overlay (the booted rw qcow2). During a freeze it is a stable snapshot
    /// source; the dirty-tracked build path reads its delta extents directly from it.
    pub fn image(&self) -> &Path {
        &self.image
    }

    /// Drain the block device's dirty-cluster set over the control socket: the guest-logical
    /// byte ranges mutated since the previous drain, split into `(written, discarded)` — clusters
    /// written since then vs. clusters only freed or zeroed (to hole, not read). Also
    /// flushes the device's writes to the image file, so a subsequent host-side read of `image()`
    /// sees them. Quiesce the guest first to keep writes from racing the drain. Once the VMM
    /// records a lost write or disk failure, every drain reply yields [`LostGuestWrite`].
    pub fn drain_dirty(&self) -> Result<DrainedDirty> {
        use std::io::Write;
        let sock = &self.dirty_socket;
        let mut conn = vk_core::unixpath::connect(sock)
            .with_context(|| format!("connecting dirty-control socket {}", sock.display()))?;
        conn.write_all(b"D").context("dirty-control: send DRAIN")?;
        read_drain_reply(&mut conn, &self.image)
    }

    /// Flush the stage disk's write-back cache to the host image over the block-control socket,
    /// so a later host read (export / cache) sees a complete image once the VMM is killed.
    /// Best-effort: an error is logged and the caller kills the VMM regardless.
    fn flush_disk(&self) {
        use std::io::{Read, Write};
        let sock = &self.dirty_socket;
        let flush = || -> Result<()> {
            let mut conn = vk_core::unixpath::connect(sock)
                .with_context(|| format!("connecting block-control socket {}", sock.display()))?;
            conn.write_all(b"F").context("block-control: send FLUSH")?;
            let mut ack = [0u8; 1];
            conn.read_exact(&mut ack)
                .context("block-control: read FLUSH ack")?;
            ensure!(ack[0] == 0, "block-control: FLUSH reported an error");
            Ok(())
        };
        if let Err(e) = flush() {
            eprintln!(
                "virtkit: flushing the stage disk before shutdown failed ({e:#}) — the image \
                 may be incomplete"
            );
        }
    }

    /// Run the guest shutdown steps without stopping the VM: remove agent-created mountpoints
    /// and stubs, quiesce, and flush the block device to the host image. [`Self::finish`] calls
    /// this before killing the VM. The build calls it earlier when it must drain the dirty log
    /// after `cleanup`. Guest steps run only once.
    pub async fn quiesce_for_shutdown(&mut self) {
        if !self.shutdown_quiesced {
            // Native `cleanup` removes agent-created mountpoints and stubs, then quiesces even a
            // shell-less `FROM scratch` stage. Older agents fall back to native fsfreeze, then
            // shell `sync`. The guest is killed next, so no thaw is needed.
            let cleaned = self.guest_ok(&[GUEST_AGENT, "cleanup"]).await;
            if !cleaned {
                // Without `cleanup`, the image can retain agent-created mountpoints, stubs, and
                // their record; a later build would treat that record as its own. Report this so
                // the stage is not mistaken for a clean one.
                eprintln!(
                    "virtkit: the guest's cleanup step did not run — an image committed from \
                     this guest may keep the agent's ephemeral mountpoints"
                );
            }
            let quiesced = cleaned || self.guest_ok(&[GUEST_AGENT, "fsfreeze", "-f", "/"]).await;
            if !quiesced {
                let _ = crate::guestexec::exec_script(
                    &self.addr,
                    &["sync".to_string()],
                    Vec::new(),
                    None,
                    &crate::guestexec::OutputSink::Inherit,
                    None,
                )
                .await;
            }
            self.shutdown_quiesced = true;
        }
        // Always flush to make writes durable before the kill; repeated flushes are cheap.
        self.flush_disk();
    }

    /// Shut the guest down and reclaim the VM. The stage image is the booted disk, so its writes
    /// are already persisted in place — there is nothing to commit, only to make durable before
    /// the kill.
    ///
    /// Quiesce the guest fs (so the image is a consistent point-in-time), flush the block
    /// device's write-back cache to the host image, then kill.
    /// libkrun keeps guest writes in that cache until an explicit flush, so a bare SIGKILL would
    /// truncate the stage qcow2 (an L2 entry past EOF a later native read rejects) — [`flush_disk`]
    /// makes it durable first, over the stage's control socket.
    pub async fn finish(mut self) -> Result<()> {
        self.quiesce_for_shutdown().await;
        let _ = self.ch.kill();
        let _ = self.ch.wait();
        // The switch is stopped rather than killed, for the same reason a run stops its own:
        // a stage whose last act is a download has that download in the counters and not yet
        // in the channel, and the build reads the channel after every stage has gone.
        if let Some(c) = self.switch.take() {
            stop_switch(c);
        }
        let _ = std::fs::remove_dir_all(&self.work);
        Ok(())
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        // a session dropped without finish() (e.g. a failed RUN) must not leak the VM.
        let _ = self.ch.kill();
        let _ = self.ch.wait();
        // The switch is stopped rather than killed, for the same reason a run stops its own:
        // a stage whose last act is a download has that download in the counters and not yet
        // in the channel, and the build reads the channel after every stage has gone.
        if let Some(c) = self.switch.take() {
            stop_switch(c);
        }
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

/// Have `args`'s run serve the shared caches `aliases` names at `registry.vk` and advertise
/// them in the guest's environment, which [`crate::sharedcache::refuse_guest_env`] checks
/// first.
pub fn lend_shared_caches(
    args: &mut RunArgs,
    aliases: &[String],
    asked_as: &'static str,
    what: &str,
) -> Result<()> {
    if aliases.is_empty() {
        return Ok(());
    }
    for alias in aliases {
        if let Err(why) = crate::sharedcache::check_alias(alias) {
            bail!("{asked_as} {alias:?} {why}");
        }
    }
    crate::sharedcache::refuse_guest_env(
        aliases,
        args.env.iter().map(|(name, _)| name.as_str()),
        what,
        asked_as,
    )?;
    let aliases = crate::sharedcache::canonical(aliases);
    args.env.extend(crate::sharedcache::guest_env(&aliases));
    args.registry_proxy = Some(RegistryProxy::Areas { aliases, asked_as });
    Ok(())
}

#[cfg(test)]
mod tests {
    use vk_core::messages::CmdResult;

    #[test]
    fn a_drain_reply_parses_or_reports_a_lost_write() {
        let block = |ranges: &[(u64, u64)]| {
            let mut buf = (ranges.len() as u32).to_le_bytes().to_vec();
            for (off, len) in ranges {
                buf.extend_from_slice(&off.to_le_bytes());
                buf.extend_from_slice(&len.to_le_bytes());
            }
            buf
        };
        let image = Path::new("/w/stage.qcow2");
        let mut reply = block(&[(0, 65536), (1 << 20, 131072)]);
        reply.extend(block(&[(4 << 20, 65536)]));
        assert_eq!(
            read_drain_reply(&mut reply.as_slice(), image).unwrap(),
            (vec![(0, 65536), (1 << 20, 131072)], vec![(4 << 20, 65536)])
        );

        let e =
            read_drain_reply(&mut LOST_WRITE_REPLY.to_le_bytes().as_slice(), image).unwrap_err();
        assert_eq!(e.downcast_ref::<LostGuestWrite>().unwrap().image, image);

        // A reply cut short is an ordinary error, not a lost write.
        let e = read_drain_reply(&mut block(&[]).as_slice(), image).unwrap_err();
        assert!(!e.is::<LostGuestWrite>(), "{e:#}");
    }

    /// A run's variables win over every copy of the name an image lists, keeping the first
    /// copy's place.
    #[test]
    fn a_run_lent_areas_serves_them_and_names_them_to_its_guest() {
        let lent = |aliases: &[&str], env: &[&str]| {
            let mut args = RunArgs {
                env: env.iter().map(|n| (n.to_string(), "x".into())).collect(),
                ..Default::default()
            };
            let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
            lend_shared_caches(&mut args, &aliases, crate::sharedcache::RUN_SHARED, "--env")
                .map(|()| args)
        };
        // Without shared caches the caller owns the registry variables.
        let args = lent(&[], &["VK_REGISTRY"]).unwrap();
        assert_eq!(args.registry_proxy, None);
        assert_eq!(args.env.len(), 1);

        let args = lent(&["task-cache", "other", "task-cache"], &["X"]).unwrap();
        assert_eq!(
            args.registry_proxy,
            Some(RegistryProxy::Areas {
                aliases: vec!["other".into(), "task-cache".into()],
                asked_as: crate::sharedcache::RUN_SHARED,
            })
        );
        let names: Vec<&str> = args.env.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "X",
                "VK_REGISTRY",
                "VK_REGISTRY_CACHES",
                "VK_REGISTRY_AREAS"
            ]
        );

        let err = format!(
            "{:#}",
            lent(&["task-cache"], &["VK_REGISTRY_AREAS"]).err().unwrap()
        );
        assert!(
            err.contains("--env sets VK_REGISTRY_AREAS, which --shared-cache sets"),
            "{err}"
        );
        let err = format!(
            "{:#}",
            lent(&["task-cache"], &["VK_REGISTRY_CACHES"])
                .err()
                .unwrap()
        );
        assert!(
            err.contains("--env sets VK_REGISTRY_CACHES, which --shared-cache sets"),
            "{err}"
        );
        let err = format!("{:#}", lent(&["Bad"], &[]).err().unwrap());
        assert!(err.starts_with("--shared-cache \"Bad\" is not"), "{err}");
    }

    #[test]
    fn a_run_variable_replaces_every_image_copy() {
        let kv = |k: &str, v: &str| (k.to_string(), v.to_string());
        let mut env = vec![
            kv("VK_REGISTRY_CACHES", "image"),
            kv("PATH", "/bin"),
            kv("VK_REGISTRY_CACHES", "image-again"),
        ];
        super::upsert_env(
            &mut env,
            &[
                kv("VK_REGISTRY_CACHES", "run"),
                kv("VK_REGISTRY", "http://registry.vk"),
            ],
        );
        assert_eq!(
            env,
            [
                kv("VK_REGISTRY_CACHES", "run"),
                kv("PATH", "/bin"),
                kv("VK_REGISTRY", "http://registry.vk"),
            ]
        );
    }

    use super::*;

    fn compose_units(yaml: &str) -> Vec<crate::compose::Unit> {
        crate::compose::parse(yaml, Path::new("/proj"), &|_| None, None).unwrap()
    }

    /// A run takes `launch-<pid>`, locked; finding it held — a gc removing a dead run's dir of
    /// a recycled pid — it takes a dir of its own name beside it, which the gc tells by its pid.
    #[test]
    fn a_held_launch_dir_is_left_to_its_holder() {
        use std::os::unix::io::AsRawFd;
        let base = std::env::temp_dir().join(format!("vk-launch-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let first = launch_dir(&base).unwrap();
        let own = base.join(format!("launch-{}", std::process::id()));
        assert_eq!(first.path, own);
        drop(first);
        std::fs::create_dir_all(&own).unwrap();
        let held = std::fs::File::open(&own).unwrap();
        // SAFETY: the fd is owned by `held`, open for the test.
        assert_eq!(
            unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let other = launch_dir(&base).unwrap();
        let name = other
            .path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            name.starts_with(&format!("launch-{}-", std::process::id())),
            "{name}"
        );
        assert!(own.is_dir(), "the held dir is its holder's");
        drop(other);
        drop(held);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A run that finds its state dir held by a `vk gc` — the holder its note names — waits for
    /// it rather than failing at once; held by anything else, it fails as before.
    #[test]
    fn a_run_waits_out_a_gc_holding_its_state_dir() {
        let dir = std::env::temp_dir().join(format!("vk-gcholder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let held = std::cell::RefCell::new(Some(lock_state_dir(&dir).unwrap()));
        // Without the note: refused once the grace is out.
        assert!(lock_state_dir_within(&dir, vec![], Duration::ZERO, || {}).is_err());

        let note = GcHolder::mark(held.borrow().as_ref().unwrap()).unwrap();
        // `/proc/locks` must name this process for the note to count, which a btrfs `TMPDIR`
        // defeats (see the test above); there the run fails as on any holder.
        if flock_holder_pid(held.borrow().as_ref().unwrap()) == Some(std::process::id() as i32) {
            let refusals = std::cell::Cell::new(0);
            let got = lock_state_dir_within(&dir, vec![], Duration::ZERO, || {
                refusals.set(refusals.get() + 1);
                if refusals.get() == 3 {
                    held.borrow_mut().take();
                }
            });
            assert!(got.is_ok(), "the run waits for the gc: {got:?}");
        }
        drop(note);
        assert!(!dir.join(GC_HOLDER).exists(), "the note goes with the gc");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pinned dir is dated by its stamp alone, which is never written through a symlink.
    #[test]
    fn the_activity_stamp_dates_a_state_dir() {
        let dir = std::env::temp_dir().join(format!("vk-active-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let stamped = |dir: &Path| {
            std::fs::symlink_metadata(dir.join(ACTIVE_STAMP))
                .ok()
                .filter(std::fs::Metadata::is_file)
                .and_then(|m| m.modified().ok())
        };
        let before = std::time::SystemTime::now() - Duration::from_secs(1);
        mark_active(&dir);
        assert!(stamped(&dir).is_some_and(|t| t >= before));
        mark_active(&dir);
        assert!(stamped(&dir).is_some_and(|t| t >= before), "marked again");

        let other = dir.join("elsewhere");
        let linked = dir.join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink(&other, linked.join(ACTIVE_STAMP)).unwrap();
        mark_active(&linked);
        assert!(!other.exists(), "a symlinked stamp is not followed");
        assert_eq!(stamped(&linked), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dead run's launch dir goes; one whose pid lives, whose lock is held, that changed
    /// within the grace, that is a symlink or that holds a run below it stays, uncounted, as
    /// does a name that is not a launch dir.
    #[test]
    fn only_dead_launch_dirs_are_collected() {
        use std::os::unix::io::AsRawFd;
        let base = std::env::temp_dir().join(format!("vk-launch-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Pids that are gone: children already reaped.
        let dead_pid = || {
            let mut child = Command::new("true").spawn().unwrap();
            let pid = child.id();
            child.wait().unwrap();
            pid
        };
        let old = std::time::SystemTime::now() - Duration::from_secs(7200);
        let launch = |pid: u32| {
            let dir = base.join(format!("launch-{pid}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("root.qcow2.tmp"), vec![1u8; 8192]).unwrap();
            std::fs::File::open(dir.join("root.qcow2.tmp"))
                .unwrap()
                .set_modified(old)
                .unwrap();
            std::fs::File::open(&dir)
                .unwrap()
                .set_modified(old)
                .unwrap();
            dir
        };
        let dead = launch(dead_pid());
        let live = launch(std::process::id());
        let held = launch(dead_pid());
        let holder = std::fs::File::open(&held).unwrap();
        // SAFETY: the fd is owned by `holder`, open for the test.
        assert_eq!(
            unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        // A run below it holds its hold lock shared, with a `~/.virtkit-active` above it.
        let nested = launch(dead_pid());
        std::fs::write(nested.join(HOLD_LOCK), b"").unwrap();
        std::fs::write(base.join(ACTIVE_STAMP), b"").unwrap();
        std::fs::create_dir_all(nested.join("inner")).unwrap();
        let below = lock_state_dir_within(
            &nested.join("inner"),
            holding_state_dirs(&nested.join("inner")),
            Duration::ZERO,
            || {},
        )
        .unwrap();
        assert_eq!(
            holding_state_dirs(&nested.join("inner")),
            [crate::vms::canonical(&nested)]
        );
        std::fs::File::open(&nested)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let fresh = base.join(format!("launch-{}", dead_pid()));
        std::fs::create_dir_all(&fresh).unwrap();
        let other = base.join("launch-notapid");
        std::fs::create_dir_all(&other).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let linked = base.join(format!("launch-{}", dead_pid()));
        std::os::unix::fs::symlink(&outside, &linked).unwrap();

        let dry = dead_launch_dirs_in(&base, DEAD_LAUNCH_GRACE, true);
        assert_eq!(dry.dirs, 1);
        assert!(dry.bytes >= 8192, "{}", dry.bytes);
        assert!(dead.is_dir(), "a dry run removes nothing");
        let real = dead_launch_dirs_in(&base, DEAD_LAUNCH_GRACE, false);
        assert_eq!((real.dirs, real.left.len()), (1, 0));
        assert!(!dead.exists());
        for kept in [&live, &held, &fresh, &other, &linked, &nested.join("inner")] {
            assert!(kept.symlink_metadata().is_ok(), "{}", kept.display());
        }
        drop((holder, below));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A value with newlines, tabs or any UTF-8 goes to the guest whole, in the boot config
    /// the agent reads; only what no environment can hold is refused, by name.
    #[test]
    fn guest_env_keeps_any_value_without_a_nul() {
        let env = vec![
            (
                "GITLAB_OMNIBUS_CONFIG".to_string(),
                "a = 1\nb = 'x'\n".to_string(),
            ),
            ("TAB".to_string(), "x\ty — ü".to_string()),
        ];
        check_guest_env(&env).unwrap();
        let cfg = vk_core::runcfg::RunConfig {
            env: env.clone(),
            ..Default::default()
        };
        let back = vk_core::runcfg::RunConfig::from_json(&cfg.to_json()).unwrap();
        assert_eq!(back.env, env);

        let err = check_guest_env(&[("K".into(), "a\0b".into())]).unwrap_err();
        assert!(err.to_string().contains("\"K\""), "{err}");
        for bad in ["", "A=B", "A\0"] {
            let err = check_guest_env(&[(bad.into(), "v".into())]).unwrap_err();
            assert!(err.to_string().contains(&format!("{bad:?}")), "{err}");
        }
    }

    /// Resolver entries after appending the primary to the siblings' hosts.
    fn primary_hosts(
        units: &[crate::compose::Unit],
        primary_idx: Option<usize>,
        hosts: &[(&str, &str)],
        ip: Option<std::net::Ipv4Addr>,
    ) -> Vec<(String, String)> {
        let mut hosts = hosts
            .iter()
            .map(|(n, a)| (n.to_string(), a.to_string()))
            .collect();
        push_primary_hosts(&mut hosts, units, primary_idx, ip);
        hosts
    }

    fn pairs(hosts: &[(String, String)]) -> Vec<(&str, &str)> {
        hosts
            .iter()
            .map(|(n, a)| (n.as_str(), a.as_str()))
            .collect()
    }

    const PRIMARY_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 168, 127, 2);

    #[test]
    fn the_primary_service_resolves_by_its_name_and_hostname_after_the_siblings() {
        let units = compose_units(
            "services:\n  dev:\n    image: a\n    hostname: builder\n  web:\n    image: b\n",
        );
        let hosts = primary_hosts(
            &units,
            Some(0),
            &[("web", "192.168.127.254")],
            Some(PRIMARY_IP),
        );
        assert_eq!(
            pairs(&hosts),
            vec![
                ("web", "192.168.127.254"),
                ("dev", "192.168.127.2"),
                ("builder", "192.168.127.2"),
            ]
        );
    }

    #[test]
    fn a_non_service_primary_resolves_by_its_default_hostname() {
        let units = compose_units("services:\n  web:\n    image: b\n");
        let hosts = primary_hosts(&units, None, &[], Some(PRIMARY_IP));
        assert_eq!(pairs(&hosts), vec![(PRIMARY_HOSTNAME, "192.168.127.2")]);
    }

    #[test]
    fn a_compose_load_writes_the_snapshot_only_when_asked() {
        let dir = std::env::temp_dir().join(format!("vk-compose-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let compose = dir.join("compose.yml");
        std::fs::write(&compose, "services:\n  app:\n    image: debian\n").unwrap();
        let snapshot = dir.join("snapshot.json");
        let mut args = RunArgs {
            compose: Some(compose),
            workspace: Some(dir.clone()),
            ..Default::default()
        };
        assert_eq!(load_compose(&args, &dir).unwrap().len(), 1);
        assert!(!snapshot.exists());
        args.compose_snapshot = Some(snapshot.clone());
        assert_eq!(load_compose(&args, &dir).unwrap().len(), 1);
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snapshot).unwrap()).unwrap();
        assert!(written["services"]["app"].is_string(), "{written}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compose_up_registers_no_primary() {
        let units = compose_units("services:\n  web:\n    image: b\n");
        let hosts = primary_hosts(&units, None, &[("web", "192.168.127.254")], None);
        assert_eq!(pairs(&hosts), vec![("web", "192.168.127.254")]);
    }

    #[test]
    fn a_sibling_keeps_a_name_the_primary_shares() {
        // The primary's hostname must not displace the sibling's service name.
        let units = compose_units(
            "services:\n  dev:\n    image: a\n    hostname: web\n  web:\n    image: b\n",
        );
        let hosts = primary_hosts(
            &units,
            Some(0),
            &[("web", "192.168.127.254")],
            Some(PRIMARY_IP),
        );
        assert_eq!(
            pairs(&hosts),
            vec![("web", "192.168.127.254"), ("dev", "192.168.127.2")]
        );
        // A service name that is also its hostname appears once.
        let plain = compose_units("services:\n  dev:\n    image: a\n");
        let hosts = primary_hosts(&plain, Some(0), &[], Some(PRIMARY_IP));
        assert_eq!(pairs(&hosts), vec![("dev", "192.168.127.2")]);
    }

    /// `PlannedServices` for `yaml`'s units, each a sibling in slot order.
    fn planned_siblings(yaml: &str) -> PlannedServices {
        let units = compose_units(yaml);
        let mut hosts = Vec::new();
        let mut provisioned = Vec::new();
        for (slot, unit) in units.into_iter().enumerate() {
            let svc = crate::units::provisioned(
                &unit,
                PathBuf::from("/tier/x.ext4"),
                Default::default(),
                crate::units::Siting {
                    gateway: std::net::Ipv4Addr::new(192, 168, 127, 1),
                    prefix: 24,
                    slot: slot as u32,
                    extra_ips: Vec::new(),
                },
                None,
            )
            .unwrap();
            hosts.push((svc.name.clone(), svc.addr.to_string()));
            provisioned.push((svc, PathBuf::from("/run"), unit));
        }
        PlannedServices {
            units: provisioned,
            start: Vec::new(),
            listen: Vec::new(),
            hosts,
            reservations: Vec::new(),
            unrouted: Vec::new(),
            primary_extra_ips: Vec::new(),
        }
    }

    #[test]
    fn compose_only_taps_refuse_runner_devices_and_switch_overlap() {
        let cfg = crate::config::Config {
            net: crate::config::Net {
                mode: "pool".into(),
                tap_prefix: "citap".into(),
                count: 4,
                ..Default::default()
            },
            ..Default::default()
        };
        let units = compose_units(
            "services:\n  db:\n    image: x\n    x-virtkit: { tap: { name: citap2 } }\n",
        );
        assert!(
            check_taps(&cfg, None, false, &units, None)
                .unwrap_err()
                .to_string()
                .contains("CI executor")
        );
        let units = compose_units(
            "services:\n  db:\n    image: x\n    x-virtkit:\n      tap: { name: t0, \
             ip: 192.168.127.9/24, gw: 192.168.127.1, dns: [1.1.1.1] }\n",
        );
        assert!(
            format!(
                "{:#}",
                check_taps(&cfg, None, false, &units, None).unwrap_err()
            )
            .contains("overlaps the switch LAN")
        );
    }

    #[test]
    fn one_tap_per_guest_and_each_tap_guest_pins_the_others() {
        let shared = "services:\n  a:\n    image: x\n    x-virtkit: { tap: { name: t0 } }\n  \
                      b:\n    image: x\n    x-virtkit: { tap: { name: t0 } }\n";
        let err = plan_taps(&mut planned_siblings(shared), None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tap t0 is claimed by both service a and service b"
        );

        let yaml = "services:\n  a:\n    image: x\n    x-virtkit: { tap: { name: t1 } }\n  \
                    b:\n    image: x\n";
        let primary = crate::net::TapNet::new("t1", None, None, None, &[]).unwrap();
        let err = plan_taps(&mut planned_siblings(yaml), Some(&primary)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tap t1 is claimed by both the primary and service a"
        );

        let mut planned = planned_siblings(yaml);
        let primary = crate::net::TapNet::new("t0", None, None, None, &[]).unwrap();
        plan_taps(&mut planned, Some(&primary)).unwrap();
        let tap_hosts: Vec<_> = planned
            .units
            .iter()
            .map(|(p, _, _)| (p.name.as_str(), p.tap_hosts.clone()))
            .collect();
        let b = &planned.hosts[1];
        assert_eq!(
            tap_hosts,
            [("a", vec![b.clone()]), ("b", Vec::new())],
            "a tap guest pins every name but its own; a switch-only one pins none"
        );
        assert_eq!(
            planned.unrouted,
            [planned.units[0].0.addr],
            "only a tap guest's switch port is leased without a route"
        );
    }

    #[test]
    fn usb_devices_need_a_kernel_of_vks_with_modules() {
        let dir = vk_testtmp::Scratch::dir("usb-kernel");
        let kernel = dir.join("vmlinux");
        std::fs::write(&kernel, vec![0x7f; 4096]).unwrap();
        let dongle = ["1-2".to_string()];
        let err = check_usb_kernel(&dongle, &kernel).unwrap_err().to_string();
        assert!(err.contains("has no USB drivers"), "{err}");
        check_usb_kernel(&[], &kernel).unwrap();

        let mut image = vec![0x7f; 4096];
        image.extend_from_slice(&[0; 512]);
        image.extend_from_slice(format!("VKMODULES2 {:016x} {:016x}\n", 4096, 512).as_bytes());
        std::fs::write(&kernel, &image).unwrap();
        check_usb_kernel(&dongle, &kernel).unwrap();

        assert!(usb_devices(&[]).unwrap().is_empty());
        let err = format!(
            "{:#}",
            usb_devices(&["invalid-selector".to_string()]).unwrap_err()
        );
        assert!(err.contains("expected VID:PID"), "{err}");
    }

    /// Minimal `RunArgs` for option-builder tests. It is not bootable: the CLI normally fills
    /// the VM name, boot timeout, and SSH user. Do not pass it to `run`.
    fn bare_args() -> RunArgs {
        RunArgs {
            source: SourceMode::Oci,
            boot_timeout_secs: 0,
            vm_name: String::new(),
            ssh_user: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn guest_status_is_success_only_for_exit_zero_or_no_status() {
        // Exit 0 and a backgrounded command (no code, no signal) are the run's success.
        assert!(
            guest_status(CmdResult {
                code: Some(0),
                signal: None
            })
            .is_ok()
        );
        assert!(
            guest_status(CmdResult {
                code: None,
                signal: None
            })
            .is_ok()
        );
    }

    #[test]
    fn guest_status_carries_a_non_zero_code_out() {
        let e = guest_status(CmdResult {
            code: Some(3),
            signal: None,
        })
        .unwrap_err();
        let result = guest_exit(&e).expect("a non-zero code is a GuestExit");
        assert_eq!((result.code, result.signal), (Some(3), None));
        assert!(e.to_string().contains("exited 3"), "{e}");
    }

    #[test]
    fn guest_status_carries_a_signal_out() {
        // A signalled command reports code = None, signal = Some(s); it must not read as
        // success. `exec::exit` re-raises the signal from the CmdResult carried here.
        let e = guest_status(CmdResult {
            code: None,
            signal: Some(9),
        })
        .unwrap_err();
        let result = guest_exit(&e).expect("a signal is a GuestExit too");
        assert_eq!((result.code, result.signal), (None, Some(9)));
        assert!(e.to_string().contains("killed by signal 9"), "{e}");
    }

    #[test]
    fn session_exit_code_never_reads_a_killed_command_as_success() {
        let r = |code, signal| session_exit_code(&CmdResult { code, signal });
        assert_eq!(r(Some(0), None).unwrap(), 0);
        assert_eq!(r(Some(2), None).unwrap(), 2);
        // SIGKILL, including an OOM kill, gives shell status 137.
        assert_eq!(r(None, Some(9)).unwrap(), 137);
        // A bogus signal number from the agent still fails.
        assert_ne!(r(None, Some(0)).unwrap(), 0);
        assert!(r(None, None).is_err());
    }

    #[test]
    fn a_boot_disk_is_never_a_file_the_run_writes() {
        let t = crate::qga::testutil::TempDir::new("boot-disk-target");
        let work = t.0.join("state");
        std::fs::create_dir_all(&work).unwrap();
        let elsewhere = t.0.join("disk.qcow2");
        std::fs::write(&elsewhere, b"disk").unwrap();
        assert!(check_boot_disk_target(&elsewhere, &work).is_ok());
        // Kept in the state dir under a name of its own: fine.
        let own = work.join("machine.qcow2");
        std::fs::write(&own, b"disk").unwrap();
        assert!(check_boot_disk_target(&own, &work).is_ok());
        // Not there yet: refused before any build, rather than found once one wrote it.
        assert!(check_boot_disk_target(&work.join("missing.qcow2"), &work).is_err());
        for name in [
            "root.qcow2",
            "root.qcow2.tmp",
            "root.qcow2.json",
            "ROOT.QCOW2",
            "svc-x",
        ] {
            let p = work.join(name);
            std::fs::write(&p, b"disk").unwrap();
            assert!(check_boot_disk_target(&p, &work).is_err(), "{name}");
            let dotted = work.join(".").join(name);
            assert!(check_boot_disk_target(&dotted, &work).is_err(), "./{name}");
            std::fs::remove_file(&p).unwrap();
        }
        let root = work.join("root.qcow2");
        std::fs::write(&root, b"disk").unwrap();
        let link = t.0.join("link.qcow2");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert!(check_boot_disk_target(&link, &work).is_err(), "symlink");
        let hard = t.0.join("hard.qcow2");
        std::fs::hard_link(&root, &hard).unwrap();
        assert!(check_boot_disk_target(&hard, &work).is_err(), "hard link");
    }

    #[test]
    fn boot_cmdline_cannot_override_vks_arguments() {
        assert!(check_boot_cmdline("root=/dev/mapper/vg00-lvroot quiet").is_ok());
        for bad in [
            "",
            "  ",
            "root=/dev/x --",
            "VIRTKIT_BOOT=disk",
            "rdinit=/sh",
            "init=/bin/sh",
            "root=/dev/x console=ttyS1",
            "root=\"/dev/x\"",
        ] {
            assert!(check_boot_cmdline(bad).is_err(), "{bad:?}");
        }
        // Its root's mode is vk's `rw` for setup, which follows it; its network is the initrd's.
        assert!(check_boot_cmdline("root=/dev/x ro ip=dhcp").is_ok());
        assert!(check_boot_cmdline("root=/dev/x nfsaddrs=dhcp").is_ok());
        assert!(check_boot_cmdline("root=/dev/x ip").is_err());
        // Their values still take the token rules every other argument does.
        for bad in ["ip=\"dhcp\"", "ip=caf\u{e9}", "nfsaddrs=a\u{1}b"] {
            let err = check_boot_cmdline(&format!("root=/dev/x {bad}")).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.starts_with("--boot-cmdline: "), "{err}");
            assert!(
                err.contains("printable ASCII without double quotes"),
                "{err}"
            );
        }
    }

    fn no_units() -> std::sync::Arc<crate::manager::Manager> {
        std::sync::Arc::new(crate::manager::Manager::new(
            "/nonexistent".into(),
            1024,
            std::net::Ipv4Addr::new(10, 0, 2, 1),
            "/nonexistent".into(),
            crate::units::BuildOpts {
                build_args: vec![],
                kernel: "/nonexistent".into(),
                agent: "/nonexistent".into(),
                cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                    registry: None,
                    insecure: false,
                    auth: Default::default(),
                }),
                local_scope: None,
                net: crate::build::BuildNet::All,
                audit: false,
                record: None,
                base_registry: None,
            },
            crate::manager::ManagerDirs {
                cache: PathBuf::from("/cache"),
                run: None,
                dev_state: None,
            },
            Duration::from_secs(1800),
            Duration::from_secs(1),
            Vec::new(),
        ))
    }

    #[test]
    fn only_a_ctrl_c_cuts_a_boot_short() {
        use crate::shutdown::RunVm;
        assert_eq!(run_vm(false, Some(libc::SIGINT)), RunVm::Booting);
        for stopped_by in [Some(libc::SIGTERM), Some(libc::SIGPIPE), None] {
            assert_eq!(run_vm(false, stopped_by), RunVm::Up, "{stopped_by:?}");
        }
        assert_eq!(run_vm(true, Some(libc::SIGINT)), RunVm::Up);
    }

    /// How the test agent responds to reboot checks.
    #[derive(Clone, Copy, Debug)]
    enum Reboot {
        No,
        /// Only `vk-agent reboot-pending` reports that systemd is about to reboot the guest.
        Pending,
        Begun,
        /// The shutdown prevents `vk-agent reboot-pending` from starting.
        NoStart,
        /// The shutdown kills `vk-agent reboot-pending`.
        Killed,
    }

    /// Serve the test agent's status and reboot checks on `socket`.
    fn agent_that_reports(socket: &Path, reboot: Reboot) -> tokio::task::JoinHandle<()> {
        use futures::{SinkExt, StreamExt};
        use vk_core::messages::{CmdResult, Message, Status};
        let listener = vk_core::net::listen(&SocketAddr::Unix(socket.to_path_buf())).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, mut sink) = listener.accept().await.unwrap();
                match stream.next().await {
                    Some(Ok(Message::CmdStatus)) => {
                        let begun = matches!(reboot, Reboot::Begun);
                        let status = Status::default().with_rebooting(begun);
                        let _ = sink.send(Message::RespStatus { status }).await;
                    }
                    Some(Ok(Message::CmdExec(cmd))) => {
                        assert_eq!(cmd.args, ["reboot-pending"]);
                        if matches!(reboot, Reboot::NoStart) {
                            let msg = "permission denied".to_string();
                            let _ = sink.send(Message::StartErr { msg }).await;
                            continue;
                        }
                        let done = match reboot {
                            Reboot::Killed => CmdResult {
                                code: None,
                                signal: Some(libc::SIGTERM),
                            },
                            _ => CmdResult {
                                code: Some(matches!(reboot, Reboot::No).into()),
                                signal: None,
                            },
                        };
                        let _ = sink.send(Message::StartOK).await;
                        let _ = sink.send(Message::ExecDone(done)).await;
                    }
                    _ => {}
                }
            }
        })
    }

    /// A VM whose command has just ended: its VMM, its control socket and its agent's socket.
    struct EndedCommand {
        dir: crate::testutil::TmpDir,
        vmm: vk_testchild::Kept,
        boot: crate::reboot::Boot,
        /// Kept until the end: a bound socket keeps its inode number from being used again.
        binds: Vec<std::os::unix::net::UnixListener>,
    }

    impl EndedCommand {
        fn new(name: &str) -> Self {
            let dir = crate::testutil::scratch(name);
            let control = dir.0.join("vmm.sock");
            let binds = vec![std::os::unix::net::UnixListener::bind(&control).unwrap()];
            Self {
                vmm: vk_testchild::Kept::spawn(std::process::Command::new("sleep").arg("600")),
                boot: crate::reboot::Boot::current(&control),
                dir,
                binds,
            }
        }

        fn agent(&self) -> PathBuf {
            self.dir.0.join("exec.sock")
        }

        /// Bind the control socket again, as the next boot of the VM does.
        fn restart(&mut self) {
            let control = self.dir.0.join("vmm.sock");
            std::fs::remove_file(&control).unwrap();
            (self.binds).push(std::os::unix::net::UnixListener::bind(&control).unwrap());
        }

        /// Whether a reboot ended the command, with up to `answer` seconds for the agent to answer.
        async fn by_reboot(&mut self, answer: u64) -> bool {
            let addr = SocketAddr::Unix(self.agent());
            let answer = crate::vms::Deadline::in_secs(answer);
            restarted_after_end(&mut self.vmm, &addr, &self.boot, answer).await
        }
    }

    #[tokio::test]
    async fn a_command_that_finished_is_not_taken_for_a_reboot() {
        let mut vm = EndedCommand::new("ended-finished");
        let _agent = agent_that_reports(&vm.agent(), Reboot::No);
        assert!(!vm.by_reboot(60).await);
    }

    #[tokio::test]
    async fn a_command_that_a_reboot_ended_is_told_once_the_vm_restarts() {
        for reboot in [
            Reboot::Begun,
            Reboot::Pending,
            Reboot::NoStart,
            Reboot::Killed,
        ] {
            let mut vm = EndedCommand::new("ended-reboot");
            let _agent = agent_that_reports(&vm.agent(), reboot);
            let early = tokio::time::timeout(Duration::from_millis(300), vm.by_reboot(60)).await;
            assert!(early.is_err(), "the VM has not restarted ({reboot:?})");
            vm.restart();
            assert!(vm.by_reboot(60).await, "{reboot:?}");
        }
    }

    /// A guest that shuts down may have stopped its agent before the host asks.
    #[tokio::test]
    async fn an_agent_that_does_not_answer_may_be_rebooting() {
        let mut vm = EndedCommand::new("ended-mute");
        assert!(!vm.by_reboot(0).await, "neither an answer nor a restart");
        vm.restart();
        assert!(vm.by_reboot(60).await);
    }

    #[tokio::test]
    async fn a_guest_that_powers_off_is_not_rebooting() {
        for reboot in [None, Some(Reboot::Begun)] {
            let mut vm = EndedCommand::new("ended-off");
            let _agent = reboot.map(|r| agent_that_reports(&vm.agent(), r));
            vm.vmm.kill().unwrap();
            assert!(!vm.by_reboot(60).await, "{reboot:?}");
        }
    }

    #[tokio::test]
    async fn a_stop_ends_the_wait_for_a_reboot() {
        let mut vm = EndedCommand::new("ended-stop");
        let _agent = agent_that_reports(&vm.agent(), Reboot::Begun);
        let addr = SocketAddr::Unix(vm.agent());
        let stopping = CancellationToken::new();
        stopping.cancel();
        assert!(!ended_by_reboot(&mut vm.vmm, &addr, &vm.boot, &stopping).await);
    }

    // A stop during the services' starts must fail the run with the signal's exit code — a
    // `--detach` parent reads an exit 0 as a ready run — and only completed starts are `Ok`.
    #[tokio::test]
    async fn a_stop_during_the_eager_starts_fails_the_run_with_the_signals_code() {
        let mgr = no_units();
        for (signal, code) in [(libc::SIGINT, 130), (libc::SIGTERM, 143)] {
            let e = start_eager(
                &mgr,
                &[],
                &Default::default(),
                false,
                std::future::ready(Stopped(signal)),
                std::future::pending::<Stopped>,
            )
            .await
            .unwrap_err();
            let stopped = e.downcast_ref::<Stopped>().expect("a stop is a Stopped");
            assert_eq!(stopped.exit_code(), code);
        }
        start_eager(
            &mgr,
            &[],
            &Default::default(),
            false,
            std::future::pending(),
            std::future::pending::<Stopped>,
        )
        .await
        .expect("every start completed");
    }

    fn reply(ok: bool) -> vk_core::fleetctl::Reply {
        match ok {
            true => vk_core::fleetctl::Reply::ok("up"),
            false => vk_core::fleetctl::Reply::err("boom"),
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn b_needs_a() -> std::collections::HashMap<String, Vec<String>> {
        [("B".to_string(), names(&["A"]))].into()
    }

    // B starts only once A is up; C, independent, starts alongside A: A's start returns only
    // once C's has begun.
    #[test]
    fn a_service_starts_once_its_dependencies_are_up_the_others_alongside() {
        let a_up = std::sync::atomic::AtomicBool::new(false);
        let both = std::sync::Barrier::new(2);
        let started = std::sync::Mutex::new(Vec::new());
        let r = start_services(
            &names(&["A", "B", "C"]),
            &b_needs_a(),
            &Boot::default(),
            |name| {
                started.lock().unwrap().push(name.to_string());
                match name {
                    "A" => {
                        both.wait();
                        a_up.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    "B" => assert!(a_up.load(std::sync::atomic::Ordering::SeqCst)),
                    _ => {
                        both.wait();
                    }
                }
                reply(true)
            },
            || panic!("nothing failed"),
        );
        assert_eq!(r, Ok(()));
        let mut started = started.into_inner().unwrap();
        started.sort();
        assert_eq!(started, names(&["A", "B", "C"]));
    }

    // A failed start stops every service once and returns its error; its dependents never
    // start.
    #[test]
    fn a_failed_start_stops_all_and_its_dependents_never_start() {
        let stops = std::sync::atomic::AtomicUsize::new(0);
        let r = start_services(
            &names(&["A", "B"]),
            &b_needs_a(),
            &Boot::default(),
            |name| {
                assert_eq!(name, "A", "B depends on the failed A");
                reply(false)
            },
            || {
                stops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        );
        assert_eq!(r, Err(("A".to_string(), "boom".to_string(), false)));
        // Preserve the cache miss so the run exits 3.
        let r = start_services(
            &names(&["A"]),
            &Default::default(),
            &Boot::default(),
            |_| vk_core::fleetctl::Reply::not_built("A is not built"),
            || {},
        );
        assert_eq!(
            r,
            Err(("A".to_string(), "A is not built".to_string(), true))
        );
        assert_eq!(stops.into_inner(), 1);
    }

    // Two failures stop the services once, for the first.
    #[test]
    fn only_the_first_failure_stops_all() {
        let both = std::sync::Barrier::new(2);
        let stops = std::sync::atomic::AtomicUsize::new(0);
        let r = start_services(
            &names(&["A", "C"]),
            &Default::default(),
            &Boot::default(),
            |_| {
                both.wait();
                reply(false)
            },
            || {
                stops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        );
        assert!(matches!(r, Err((ref name, _, false)) if name == "A" || name == "C"));
        assert_eq!(stops.into_inner(), 1);
    }

    // A stop while B waits on A: B never starts.
    #[test]
    fn a_stop_keeps_waiting_services_from_starting() {
        let boot = Boot::default();
        let r = start_services(
            &names(&["A", "B"]),
            &b_needs_a(),
            &boot,
            |name| {
                assert_eq!(name, "A", "the stop came before A was up");
                boot.stop();
                reply(true)
            },
            || panic!("nothing failed"),
        );
        assert_eq!(r, Ok(()));
    }

    // The three reclaim knobs resolve in one order everywhere: a service's own
    // `x-virtkit.reclaim` wins, then the run's `--reclaim`, then `auto`. The primary's
    // marker is what a `--reclaim`-less run gives the primary guest.
    #[test]
    fn reclaim_precedence_runs_service_marker_then_flag_then_auto() {
        use vk_core::reclaim::Policy;
        let units =
            |yaml: &str| crate::compose::parse(yaml, Path::new("/base"), &|_| None, None).unwrap();
        let yaml = "services:\n  a:\n    image: x\n    x-virtkit: { reclaim: off }\n\
                    \x20 b:\n    image: y\n";
        let policy = |units: &[crate::compose::Unit], name: &str| {
            units.iter().find(|u| u.name == name).unwrap().reclaim
        };

        // No --reclaim: the declaring service keeps its own, the other is left to the
        // boot-time default rather than being pinned here.
        let mut u = units(yaml);
        default_reclaim(&mut u, None);
        assert_eq!(policy(&u, "a"), Some(Policy::Off));
        assert_eq!(policy(&u, "b"), None);

        // --reclaim fills in only the services that declared nothing.
        let mut u = units(yaml);
        default_reclaim(&mut u, Some(Policy::Percent(5)));
        assert_eq!(policy(&u, "a"), Some(Policy::Off));
        assert_eq!(policy(&u, "b"), Some(Policy::Percent(5)));

        // Both guest kinds resolve their own policy through the same helper: what the
        // service declared wins, then the run-wide flag, then auto.
        assert_eq!(effective_reclaim(None, None), Policy::Auto);
        assert_eq!(
            effective_reclaim(None, Some(Policy::Percent(5))),
            Policy::Percent(5)
        );
        assert_eq!(effective_reclaim(Some(Policy::Off), None), Policy::Off);
        assert_eq!(
            effective_reclaim(Some(Policy::Off), Some(Policy::Floor(64))),
            Policy::Off
        );
    }

    /// `x-virtkit.dax` wins, then the run's `--dax`; a service that declared neither is
    /// left to the boot-time default rather than being pinned here.
    #[test]
    fn default_dax_fills_in_only_the_services_that_declared_nothing() {
        use crate::vmm::Dax;
        let yaml = "services:\n  a:\n    image: x\n    x-virtkit: { dax: off }\n\
                    \x20 b:\n    image: y\n";
        let units = || crate::compose::parse(yaml, Path::new("/base"), &|_| None, None).unwrap();
        let policy = |units: &[crate::compose::Unit], name: &str| {
            units.iter().find(|u| u.name == name).unwrap().dax
        };

        let mut u = units();
        default_dax(&mut u, None);
        assert_eq!(policy(&u, "a"), Some(Dax::Off));
        assert_eq!(policy(&u, "b"), None);

        let mut u = units();
        default_dax(&mut u, Some(Dax::Window(Some(1 << 30))));
        assert_eq!(policy(&u, "a"), Some(Dax::Off));
        assert_eq!(policy(&u, "b"), Some(Dax::Window(Some(1 << 30))));
    }

    #[test]
    fn dax_precedence_and_the_tag_list_the_agent_reads() {
        use crate::vmm::Dax;
        // A service's own window wins over the run's, which wins over the default.
        assert_eq!(
            effective_dax(Some(Dax::Off), Some(Dax::Window(Some(1 << 30)))),
            Dax::Off
        );
        assert_eq!(
            effective_dax(None, Some(Dax::Window(Some(1 << 30)))),
            Dax::Window(Some(1 << 30))
        );
        assert_eq!(effective_dax(None, None), crate::vmm::DAX_DEFAULT);

        // The agent is told the tags that actually got a window, and nothing else — a
        // share mounted `dax=always` without one would fall back on every boot.
        let share = |tag: &str, dax: Option<Dax>| crate::vmm::FsShare {
            tag: tag.into(),
            host_dir: PathBuf::new(),
            read_only: false,
            dax: dax.and_then(Dax::share),
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            hidden_mode: 0,
            ignore: Default::default(),
            cache: crate::vmm::ShareCache::Auto,
        };
        let shares = [
            share("work", Some(crate::vmm::DAX_DEFAULT)),
            share("atop", None),
            share("vol1", Some(Dax::Window(Some(8 << 30)))),
        ];
        assert_eq!(dax_tags(&shares), "work,vol1");
        // Only the size-floored window is mounted `dax=inode`.
        assert_eq!(dax_inode_tags(&shares), "work");
        assert_eq!(dax_tags(&[share("atop", None)]), "");
        assert_eq!(dax_tags(&[]), "");
        assert_eq!(
            dax_inode_tags(&[share("vol1", Some(Dax::Window(Some(1 << 30))))]),
            ""
        );

        assert_eq!(dax_share(None, None), crate::vmm::DAX_DEFAULT.share());
        assert_eq!(dax_share(Some(Dax::Off), None), None);
        assert_eq!(
            dax_share(Some(Dax::Window(Some(1 << 30))), None).map(|d| d.window),
            Some(1 << 30)
        );
        // A named size counts as requested wherever it was named, even the default's 8G.
        let named: Dax = "8G".parse().unwrap();
        for share in [dax_share(Some(named), None), dax_share(None, Some(named))] {
            assert!(share.unwrap().requested);
        }
        assert!(!dax_share(None, None).unwrap().requested);
    }

    #[test]
    fn reclaim_cmdline_sizes_the_floor_and_says_nothing_when_off() {
        use vk_core::reclaim::Policy;
        assert_eq!(
            reclaim_cmdline(Policy::Auto, "4G").unwrap(),
            " VIRTKIT_RECLAIM=auto:256 psi=1"
        );
        assert_eq!(
            reclaim_cmdline(Policy::Percent(25), "4G").unwrap(),
            " VIRTKIT_RECLAIM=1024 psi=1"
        );
        assert_eq!(reclaim_cmdline(Policy::Off, "4G").unwrap(), "");
        // A guest RAM the sizer cannot read is an error naming it, not a silent floor.
        let e = reclaim_cmdline(Policy::Auto, "lots")
            .unwrap_err()
            .to_string();
        assert!(e.contains("lots"), "{e}");
    }

    // Both the atop knob and the reclaim knob want psi=1; a guest that records and trims
    // asks for it once, whichever of the two lands first.
    #[test]
    fn push_knob_asks_for_psi_once() {
        let mut cmdline = String::from("console=ttyS0");
        push_knob(&mut cmdline, " VIRTKIT_ATOP=a:/m:30 psi=1");
        push_knob(&mut cmdline, " VIRTKIT_RECLAIM=auto:256 psi=1");
        assert_eq!(
            cmdline,
            "console=ttyS0 VIRTKIT_ATOP=a:/m:30 psi=1 VIRTKIT_RECLAIM=auto:256"
        );
        // Either order, and an empty knob adds nothing.
        let mut cmdline = String::from("console=ttyS0");
        push_knob(&mut cmdline, " VIRTKIT_RECLAIM=auto:256 psi=1");
        push_knob(&mut cmdline, "");
        push_knob(&mut cmdline, " VIRTKIT_ATOP=a:/m:30 psi=1");
        assert_eq!(
            cmdline,
            "console=ttyS0 VIRTKIT_RECLAIM=auto:256 psi=1 VIRTKIT_ATOP=a:/m:30"
        );
    }

    #[test]
    fn project_dir_prefers_workspace_then_workdir_then_cwd() {
        let mut args = bare_args();
        let cwd = std::fs::canonicalize(".").unwrap();
        assert_eq!(project_dir(&args), Some(cwd.clone()));
        // Canonicalize a relative --workdir like `vk list DIR`.
        args.workdir = Some(PathBuf::from("."));
        assert_eq!(project_dir(&args), Some(cwd));
        args.workspace = Some(PathBuf::from("/"));
        assert_eq!(project_dir(&args), Some(PathBuf::from("/")));
    }

    /// An `image:` primary misses before its first `up`. After `up`, cache-only acquisition
    /// reuses the keyed `root.qcow2` export left for the next boot.
    #[test]
    fn an_image_primary_starts_again_from_what_its_up_exported() {
        let tmp = std::env::temp_dir().join(format!("vk-run-image-primary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let (kernel, agent) = (tmp.join("kernel"), tmp.join("agent"));
        for asset in [&kernel, &agent] {
            std::fs::write(asset, "").unwrap();
        }
        let yaml = "services:\n  app:\n    image: scratch\n";
        let units = crate::compose::parse(yaml, &tmp, &|_| None, None).unwrap();
        let mut args = bare_args();
        args.cache = crate::build::CacheOpts {
            registry: Some(tmp.join("cache").display().to_string()),
            ..Default::default()
        };
        let acquire = |args: &RunArgs| {
            build_compose_images(args, &tmp, &kernel, &agent, &units, Some(0)).map(drop)
        };
        args.require_cached = true;
        let err = acquire(&args).unwrap_err();
        assert!(crate::build::not_cached(&err), "{err:#}");
        args.require_cached = false;
        acquire(&args).unwrap();
        assert!(tmp.join("root.qcow2").is_file());
        args.require_cached = true;
        acquire(&args).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn every_build_a_run_launches_carries_the_whole_cache() {
        let mut args = bare_args();
        args.cache = crate::build::CacheOpts {
            registry: Some("registry.example/cache".into()),
            insecure: true,
            auth: crate::cachedest::CacheAuth {
                username: "ci".into(),
                password_file: Some("/etc/vk/pass".into()),
                ..Default::default()
            },
        };
        let kernel = Path::new("/vmlinux");
        let agent = Path::new("/vk-agent");

        // Destination and credentials together. Taking one and defaulting the other sends an
        // authenticated host at a gated registry anonymously, and every build there misses.
        let carried =
            |registry: Option<&str>, insecure: bool, auth: &crate::cachedest::CacheAuth| {
                assert_eq!(registry, Some("registry.example/cache"));
                assert!(insecure);
                assert_eq!(auth.username, "ci");
                assert_eq!(
                    auth.password_file.as_deref(),
                    Some(Path::new("/etc/vk/pass"))
                );
            };
        let o = dockerfile_build_options(&args, kernel, agent, PathBuf::from("/root.ext4"), None);
        carried(
            o.cache.configured().registry.as_deref(),
            o.cache.configured().insecure,
            &o.cache.configured().auth,
        );
        let o = manager_build_opts(&args, kernel, agent);
        carried(
            o.cache.configured().registry.as_deref(),
            o.cache.configured().insecure,
            &o.cache.configured().auth,
        );
        let o = service_build_options(&args, kernel, agent);
        carried(
            o.cache.configured().registry.as_deref(),
            o.cache.configured().insecure,
            &o.cache.configured().auth,
        );
    }

    /// Every build a run launches asks for base images on the config's registry with its
    /// credential.
    #[test]
    fn every_build_a_run_launches_asks_the_registry_for_its_bases() {
        let mut args = bare_args();
        let cfg: crate::config::Config =
            toml::from_str("[registry]\nrepo = \"reg.example/t\"\n").unwrap();
        args.base_registry = cfg.registry;
        let (kernel, agent) = (Path::new("/vmlinux"), Path::new("/vk-agent"));
        let repo = |rg: Option<&crate::config::Registry>| rg.map(|r| r.repo.clone());
        let want = Some("reg.example/t".to_string());
        let o = dockerfile_build_options(&args, kernel, agent, PathBuf::from("/root.ext4"), None);
        assert_eq!(repo(o.base_registry.as_ref()), want);
        assert_eq!(
            repo(
                manager_build_opts(&args, kernel, agent)
                    .base_registry
                    .as_ref()
            ),
            want
        );
        assert_eq!(
            repo(
                service_build_options(&args, kernel, agent)
                    .base_registry
                    .as_ref()
            ),
            want
        );
    }

    // Exercise the real raw_connect path through a Unix socket. `serve` controls split
    // writes, while an empty `serve` and long `hold` model a silent peer.
    async fn probe_against(
        name: &str,
        serve: &'static [&'static [u8]],
        hold: Duration,
        budget: Duration,
    ) -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("vk-sshprobe-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let accept = tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                for (i, chunk) in serve.iter().enumerate() {
                    // Let split writes verify that the probe waits for all four bytes.
                    if i > 0 {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    let _ = conn.write_all(chunk).await;
                }
                // Keep the connection open so failure cannot come from EOF.
                tokio::time::sleep(hold).await;
            }
        });
        let result = ssh_greets(&SocketAddr::Unix(path.clone()), budget).await;
        accept.abort();
        let _ = std::fs::remove_file(&path);
        result
    }

    /// `vk run`'s allowlist flags: none of them leaves egress unrestricted; any of them,
    /// `--egress-restrict` alone included, is a restricted list, as `vk dev`'s `egress =
    /// "restricted"` reads its own.
    #[test]
    fn egress_flags_make_a_restricted_allowlist() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(egress_from_flags(&[], &[], false, true).unwrap(), None);
        // No flag needs no switch.
        assert_eq!(egress_from_flags(&[], &[], false, false).unwrap(), None);
        assert_eq!(
            egress_from_flags(
                &s(&["10.0.0.0/8", "192.0.2.10:22"]),
                &s(&["debian.org"]),
                false,
                true
            )
            .unwrap(),
            Some(crate::switch::EgressFile {
                allow_ip: s(&["10.0.0.0/8", "192.0.2.10:22"]),
                allow_name: s(&["debian.org"]),
            })
        );
        // Empty lists under --egress-restrict: deny everything, not nothing.
        assert_eq!(
            egress_from_flags(&[], &[], true, true).unwrap(),
            Some(crate::switch::EgressFile::default())
        );
    }

    /// A bad entry or a run with no switch to enforce the list fails before any work, naming
    /// the flag.
    #[test]
    fn egress_flags_refuse_what_the_switch_could_not_enforce() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let err = |ips: &[&str], names: &[&str], restrict: bool, net: bool| {
            format!(
                "{:#}",
                egress_from_flags(&s(ips), &s(names), restrict, net).unwrap_err()
            )
        };
        for (ips, names, restrict) in [
            (&["10.0.0.0/8"][..], &[][..], false),
            (&[], &["debian.org"], false),
            (&[], &[], true),
        ] {
            let msg = err(ips, names, restrict, false);
            assert!(msg.contains("require --net (or --compose)"), "{msg}");
        }
        let msg = err(&[], &["https://debian.org"], false, true);
        assert!(
            msg.contains("--allow-name") && msg.contains("DNS suffix"),
            "{msg}"
        );
        let msg = err(&[], &["*.debian.org"], false, true);
        assert!(msg.contains("--allow-name"), "{msg}");
        let msg = err(&["2001:db8::/32"], &[], false, true);
        assert!(
            msg.contains("--allow-ip") && msg.contains("IPv6 is refused"),
            "{msg}"
        );
        let msg = err(&["10.0.0.0/33"], &[], false, true);
        assert!(
            msg.contains("--allow-ip") && msg.contains("prefix"),
            "{msg}"
        );
        let msg = err(&["debian.org"], &[], false, true);
        assert!(msg.contains("--allow-ip"), "{msg}");
    }

    /// A tap guest escapes the switch: an allowlist, even an empty one, or an egress audit is
    /// refused, naming what to drop.
    #[test]
    fn a_tap_refuses_what_the_switch_enforces() {
        assert!(check_tap_bypass(&RunArgs::default()).is_ok());
        let allow = RunArgs {
            egress_allow: Some(crate::switch::EgressFile::default()),
            ..RunArgs::default()
        };
        let msg = check_tap_bypass(&allow).unwrap_err().to_string();
        assert!(msg.contains("--allow-ip") && msg.contains("tap"), "{msg}");
        let audit = RunArgs {
            audit_egress: true,
            ..RunArgs::default()
        };
        let msg = check_tap_bypass(&audit).unwrap_err().to_string();
        assert!(msg.contains("--audit-egress"), "{msg}");
    }

    /// The run switch is restricted by any allowlist, an empty one included, unless it follows
    /// a file — which then carries the lists, written before the switch reads it.
    #[test]
    fn switch_egress_restricts_by_list_or_follows_a_file() {
        let t = crate::qga::testutil::TempDir::new("run-egress");
        let path = t.0.join("egress.json");

        let open = RunArgs::default();
        let e = switch_egress(&open).unwrap();
        assert!(!e.restrict);
        assert_eq!(e.file, None);
        assert!(e.allow_ip.is_empty());
        assert!(e.allow_name.is_empty());

        // A file without an allowlist is ignored, and never written.
        let file_only = RunArgs {
            egress_file: Some(path.clone()),
            ..RunArgs::default()
        };
        let e = switch_egress(&file_only).unwrap();
        assert!(!e.restrict);
        assert_eq!(e.file, None);
        assert!(!path.exists());

        let allow = crate::switch::EgressFile {
            allow_ip: vec!["10.0.0.0/8".into()],
            allow_name: vec!["debian.org".into()],
        };
        let listed = RunArgs {
            egress_allow: Some(allow.clone()),
            ..RunArgs::default()
        };
        let e = switch_egress(&listed).unwrap();
        assert!(e.restrict);
        assert_eq!(e.file, None);
        assert_eq!(
            (e.allow_ip, e.allow_name),
            (&allow.allow_ip[..], &allow.allow_name[..])
        );

        let deny = RunArgs {
            egress_allow: Some(crate::switch::EgressFile::default()),
            ..RunArgs::default()
        };
        assert!(switch_egress(&deny).unwrap().restrict);

        let followed = RunArgs {
            egress_allow: Some(allow.clone()),
            egress_file: Some(path.clone()),
            ..RunArgs::default()
        };
        let e = switch_egress(&followed).unwrap();
        assert!(!e.restrict);
        assert_eq!(e.file, Some(path.as_path()));
        assert!(e.allow_ip.is_empty());
        assert!(e.allow_name.is_empty());
        let written: crate::switch::EgressFile =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(written, allow);

        let unwritable = RunArgs {
            egress_allow: Some(allow),
            egress_file: Some(t.0.join("missing/egress.json")),
            ..RunArgs::default()
        };
        let err = format!("{:#}", switch_egress(&unwritable).err().unwrap());
        assert!(err.contains("writing the egress allowlist"), "{err}");
    }

    #[tokio::test]
    async fn the_ssh_probe_accepts_only_a_real_server_greeting() {
        // Neither runs out: the probe ends at the fourth byte, and the server is aborted.
        let hold = Duration::from_secs(3600);
        let budget = Duration::from_secs(60);
        assert!(
            probe_against("greeting", &[b"SSH-2.0-virtkit\r\n"], hold, budget)
                .await
                .is_ok()
        );
        assert!(
            probe_against("split", &[b"SS", b"H-2.0-virtkit\r\n"], hold, budget)
                .await
                .is_ok()
        );
        let err = probe_against("http", &[b"HTTP/1.1 400\r\n"], hold, budget)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("answered \"HTTP\""), "{err:#}");
    }

    #[tokio::test]
    async fn the_ssh_probe_gives_up_on_a_port_that_accepts_and_says_nothing() {
        // A successful dial must not mark a silent peer ready.
        // Held open past the budget, so the probe can only end by giving up.
        let err = probe_against(
            "silent",
            &[],
            Duration::from_secs(3600),
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("no identification string"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn the_ssh_probe_fails_when_nothing_listens() {
        let path =
            std::env::temp_dir().join(format!("vk-sshprobe-none-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(
            ssh_greets(&SocketAddr::Unix(path), Duration::from_secs(2))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_ssh_wait_reports_the_boot_failure_and_the_deadline() {
        let console = std::env::temp_dir().join(format!("vk-sshwait-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&console);
        let dead = std::env::temp_dir().join(format!("vk-sshwait-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&dead);
        let addr = SocketAddr::Unix(dead);

        // Report an exited VMM as a boot failure rather than waiting.
        let mut gone = Command::new("true").spawn().unwrap();
        gone.wait().unwrap();
        let err = wait_ssh_serving(&mut gone, &addr, &console, Instant::now(), 120)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("exited during boot"),
            "a dead VMM is the boot failing, not a slow listener: {err:#}"
        );

        // Report the configured deadline when a live VMM never serves SSH.
        let mut alive = crate::testchild::Kept::spawn(Command::new("sleep").arg("600"));
        let waited = wait_ssh_serving(&mut alive, &addr, &console, Instant::now(), 120).await;
        let _ = alive.kill();
        let _ = alive.wait();
        let err = waited.unwrap_err();
        assert!(
            format!("{err:#}").contains("never started accepting after 120s"),
            "{err:#}"
        );
    }

    #[test]
    fn a_registry_label_names_what_booted() {
        let df = |p: &str| vec![PathBuf::from(p)];
        // Compose-primary and image boots retain their requested names.
        assert_eq!(registry_label(Some("api"), "", &[], None), "api");
        assert_eq!(registry_label(None, "alpine:3", &[], None), "alpine:3");
        // A `-f` boot uses its Dockerfile, including the directory for a generic name.
        assert_eq!(
            registry_label(None, "", &df("/repo/.devcontainer/Dockerfile"), None),
            ".devcontainer/Dockerfile"
        );
        assert_eq!(
            registry_label(None, "", &df("/repo/Dockerfile.ci"), None),
            "Dockerfile.ci"
        );
        // Generic matching is case-insensitive and includes `Containerfile`.
        assert_eq!(
            registry_label(None, "", &df("/repo/DOCKERFILE"), None),
            "repo/DOCKERFILE"
        );
        assert_eq!(
            registry_label(None, "", &df("/repo/Containerfile"), None),
            "repo/Containerfile"
        );
        // Append a named target and count additional files in the shared stage namespace.
        assert_eq!(
            registry_label(None, "", &df("/repo/Dockerfile"), Some("dev")),
            "repo/Dockerfile:dev"
        );
        let two = [
            PathBuf::from("/repo/base.dockerfile"),
            PathBuf::from("/repo/app.dockerfile"),
        ];
        assert_eq!(registry_label(None, "", &two, None), "app.dockerfile +1");
        assert_eq!(
            registry_label(None, "", &two, Some("dev")),
            "app.dockerfile:dev +1"
        );
        // When both are given, the Dockerfile supplies the rootfs and therefore the label.
        assert_eq!(
            registry_label(None, "alpine:3", &df("/repo/Dockerfile"), None),
            "repo/Dockerfile"
        );
        // Equivalent path spellings name the same file after resolving the parent.
        let cwd = std::env::current_dir().unwrap();
        let here = cwd.file_name().unwrap().to_string_lossy().into_owned();
        for spelling in ["Dockerfile", "./Dockerfile"] {
            assert_eq!(
                registry_label(None, "", &df(spelling), None),
                format!("{here}/Dockerfile"),
                "{spelling} must name the directory holding it"
            );
        }
        // Preserve a fallback when no source is named.
        assert_eq!(registry_label(None, "", &[], None), "vm");
    }

    #[test]
    fn the_exec_channel_never_reruns_an_entrypoint_that_is_already_pid_1() {
        let image_entrypoint = ["/prepare-machine.sh".to_string()];
        let primary = vk_core::runcfg::RunConfig {
            entrypoint: vec!["/prepare-machine.sh".into()],
            cmd: vec!["serve".into()],
            ..Default::default()
        };
        // the axes that keep the agent (or the image's init) at PID 1 wrap a trailing
        // command in the image's entrypoint and fall back to a --primary service's own argv
        for init in [InitSource::Default, InitSource::Image] {
            let (entrypoint, fallback) =
                exec_channel_argv(init, &image_entrypoint, None, Some(&primary));
            assert_eq!(entrypoint, image_entrypoint);
            assert_eq!(fallback, ["/prepare-machine.sh", "serve"]);
        }
        // under `--init entrypoint` that argv is PID 1 already, so neither runs again
        let (entrypoint, fallback) = exec_channel_argv(
            InitSource::Entrypoint,
            &image_entrypoint,
            None,
            Some(&primary),
        );
        assert!(entrypoint.is_empty(), "a trailing command runs unwrapped");
        assert!(
            fallback.is_empty(),
            "no command falls through to the boot-info probe"
        );
        // the `-f`/plain-image shape: no --primary config, so only the entrypoint differs
        assert_eq!(
            exec_channel_argv(InitSource::Image, &image_entrypoint, None, None),
            (&image_entrypoint[..], Vec::new())
        );
        assert_eq!(
            exec_channel_argv(InitSource::Entrypoint, &image_entrypoint, None, None),
            (&[][..], Vec::new())
        );
    }

    #[test]
    fn image_command_falls_back_to_the_images_entrypoint_and_cmd() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Plain images and `-f` builds use the same `docker run` argument order.
        let image_entrypoint = s(&["/entry.sh"]);
        let (entrypoint, fallback) = exec_channel_argv(
            InitSource::Default,
            &image_entrypoint,
            Some(&s(&["serve", "--port", "80"])),
            None,
        );
        assert_eq!(entrypoint, image_entrypoint);
        assert_eq!(fallback, s(&["/entry.sh", "serve", "--port", "80"]));
        // CMD alone (stashapp/stash).
        let (_, fallback) = exec_channel_argv(InitSource::Default, &[], Some(&s(&["stash"])), None);
        assert_eq!(fallback, s(&["stash"]));
        // `--primary` takes precedence even though the CLI rejects the combination.
        let primary = vk_core::runcfg::RunConfig {
            cmd: s(&["svc"]),
            ..Default::default()
        };
        let (_, fallback) = exec_channel_argv(
            InitSource::Default,
            &[],
            Some(&s(&["stash"])),
            Some(&primary),
        );
        assert_eq!(fallback, s(&["svc"]));
    }

    #[test]
    fn handoff_tokens_name_the_axis_the_guest_agent_reads() {
        // default: the agent keeps PID 1, so there is nothing to hand off
        assert_eq!(InitSource::Default.handoff_tokens(), "");
        // the image's own init needs its path spelled out on the cmdline
        assert_eq!(
            InitSource::Image.handoff_tokens(),
            " VIRTKIT_INIT=image VIRTKIT_HANDOFF=/sbin/init"
        );
        // the entrypoint argv rides the boot config instead, so no handoff path here —
        // one with spaces in it could not survive the kernel cmdline
        assert_eq!(
            InitSource::Entrypoint.handoff_tokens(),
            " VIRTKIT_INIT=entrypoint"
        );
        // both image axes hand PID 1 over, so both take the preinit boot medium
        assert!(InitSource::Image.is_image() && InitSource::Entrypoint.is_image());
        assert!(!InitSource::Default.is_image());
        // the axis names itself the way the user spelled it, for the guard messages
        assert_eq!(
            [
                InitSource::Default.to_string(),
                InitSource::Image.to_string(),
                InitSource::Entrypoint.to_string()
            ],
            ["default", "image", "entrypoint"]
        );
    }

    #[test]
    fn a_refusal_names_the_kernel_flag_given() {
        let file = KernelSource::image_file("/boot/vmlinuz-6.1").unwrap();
        assert_eq!(kernel_flag(&file), "--kernel-path");
        assert_eq!(kernel_flag(&KernelSource::IMAGE), "--kernel image");
        assert_eq!(kernel_flag(&KernelSource::Path("/k".into())), "--kernel");
        let from = KernelSource::image(Some("local/k"), None).unwrap();
        assert_eq!(kernel_flag(&from), "--kernel-from");
        let both = KernelSource::image(Some("local/k"), Some("/boot/k")).unwrap();
        assert_eq!(kernel_flag(&both), "--kernel-from/--kernel-path");
    }

    #[test]
    fn the_primarys_kernel_args_are_its_services_then_the_flags() {
        let units = crate::compose::parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { kernel_args: [vsyscall=none, quiet] }\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let args = RunArgs {
            kernel_args: vec!["vsyscall=xonly".into()],
            ..Default::default()
        };
        assert_eq!(
            primary_kernel_args(&args, units.first()),
            ["vsyscall=none", "quiet", "vsyscall=xonly"]
        );
        assert_eq!(primary_kernel_args(&args, None), ["vsyscall=xonly"]);
        assert!(primary_kernel_args(&RunArgs::default(), None).is_empty());
    }

    #[test]
    fn a_kernel_refusal_names_what_selected_it() {
        let svc = KernelSource::image(Some("local/k"), None).unwrap();
        let file = KernelSource::image_file("/boot/vmlinuz-6.1").unwrap();
        let remedy = |cli: &KernelSource, primary: Option<&KernelSource>| {
            kernel_remedy(cli, primary, &effective_kernel(cli, primary))
        };
        // The service alone selected it.
        assert_eq!(
            remedy(&KernelSource::Default, Some(&svc)),
            "or drop the service's x-virtkit.kernel"
        );
        // A bare --kernel image keeps the service's: dropping either leaves an image kernel.
        assert_eq!(
            remedy(&KernelSource::IMAGE, Some(&svc)),
            "or drop --kernel image and the service's x-virtkit.kernel"
        );
        // The flag and the service name the same kernel.
        assert_eq!(
            remedy(&file, Some(&file)),
            "or drop --kernel-path and the service's x-virtkit.kernel"
        );
        // The flag overrides another kernel of the service's, or there is no service.
        assert_eq!(remedy(&file, Some(&svc)), "or drop --kernel-path");
        assert_eq!(remedy(&svc, None), "or drop --kernel-from");
        assert_eq!(remedy(&KernelSource::IMAGE, None), "or drop --kernel image");
    }

    #[test]
    fn the_cli_kernel_overrides_the_primary_service_s() {
        let file = KernelSource::image_file("/boot/vmlinuz-6.1").unwrap();
        let host = KernelSource::Path("/k/vmlinux".into());
        // `--kernel default` (unset) leaves the service's own.
        assert_eq!(effective_kernel(&KernelSource::Default, Some(&file)), file);
        assert_eq!(
            effective_kernel(&KernelSource::Default, None),
            KernelSource::Default
        );
        // A bare `--kernel image` keeps the file a service names in its image.
        assert_eq!(effective_kernel(&KernelSource::IMAGE, Some(&file)), file);
        assert_eq!(
            effective_kernel(&KernelSource::IMAGE, Some(&host)),
            KernelSource::IMAGE
        );
        // Any other `--kernel` wins.
        assert_eq!(effective_kernel(&host, Some(&file)), host);
        let other = KernelSource::image_file("/boot/vmlinuz-6.12").unwrap();
        assert_eq!(effective_kernel(&other, Some(&file)), other);
        // A kernel from another image is the service's to keep, or the flag's to override.
        let from = KernelSource::image(Some("local/k"), Some("/boot/vmlinuz-6.1")).unwrap();
        assert_eq!(effective_kernel(&KernelSource::IMAGE, Some(&from)), from);
        assert_eq!(effective_kernel(&KernelSource::Default, Some(&from)), from);
        assert_eq!(effective_kernel(&from, Some(&file)), from);
        assert_eq!(effective_kernel(&file, Some(&from)), file);
    }

    #[test]
    fn service_overrides_layer_over_the_compose_declaration() {
        let yaml = "services:\n\
             \x20 db:\n    image: d\n    x-virtkit: { cpus: 2, mem: 512M, nics: 2 }\n\
             \x20 web:\n    image: w\n";
        let mut units = crate::compose::parse(yaml, Path::new("/b"), &|_| None, None).unwrap();
        // the flag wins over the marker where given, sets an unmarked service, and
        // leaves everything unnamed alone
        apply_service_overrides(
            &mut units,
            &[("web".into(), 4)],
            &[("db".into(), "2G".into())],
            &[("web".into(), 3)],
        )
        .unwrap();
        let by = |n: &str| units.iter().find(|u| u.name == n).unwrap();
        assert_eq!(
            (by("db").cpus, by("db").mem.as_deref()),
            (Some(2), Some("2G"))
        );
        assert_eq!((by("web").cpus, by("web").mem.as_deref()), (Some(4), None));
        // The unlisted service keeps its NIC declaration; the listed service gets an
        // override despite having no declaration.
        assert_eq!((by("db").nics, by("web").nics), (2, 3));
        // An override can lower a declared count to the single-NIC default.
        apply_service_overrides(&mut units, &[], &[], &[("db".into(), 1)]).unwrap();
        assert_eq!(units.iter().find(|u| u.name == "db").unwrap().nics, 1);
        // a name matching no declared service is an error naming the declared set
        let err = apply_service_overrides(&mut units, &[("nope".into(), 1)], &[], &[]).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--service-cpus") && msg.contains("db, web"),
            "{msg}"
        );
        let err = apply_service_overrides(&mut units, &[], &[], &[("nope".into(), 2)]).unwrap_err();
        assert!(format!("{err:#}").contains("--service-nics"), "{err:#}");
        // A bundle service has one switch NIC. A tap adds a separate NIC.
        let db = units.iter().position(|u| u.name == "db").unwrap();
        units[db].source = crate::compose::Source::Bundle {
            dir: PathBuf::from("/b/win"),
            command: None,
            snapshot: false,
            machine: false,
        };
        apply_service_overrides(&mut units, &[], &[], &[("db".into(), 1)]).unwrap();
        let err = apply_service_overrides(&mut units, &[], &[], &[("db".into(), 2)]).unwrap_err();
        assert!(format!("{err:#}").contains("one NIC"), "{err:#}");
    }

    #[test]
    fn from_snapshot_starts_a_windows_service_with_a_snapshot_from_it() {
        let from = std::env::temp_dir().join(format!("vk-run-from-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&from);
        std::fs::create_dir_all(from.join("dc")).unwrap();
        std::fs::write(from.join("dc").join(crate::uefi::MANIFEST), "{}").unwrap();
        std::fs::create_dir_all(from.join("desktop")).unwrap();
        std::fs::write(from.join("desktop").join(crate::uefi::MANIFEST), "{}").unwrap();
        let mut units = crate::compose::parse(
            "services:\n  dc:\n    image: w\n  desktop:\n    image: w\n  member:\n    image: w\n\
             \x20 web:\n    image: x\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        for unit in units.iter_mut().filter(|u| u.name != "web") {
            unit.source = crate::compose::Source::Bundle {
                dir: PathBuf::from("/b/win"),
                command: None,
                snapshot: false,
                machine: unit.name == "desktop",
            };
        }
        for unit in &mut units {
            use_snapshot(unit, &from);
        }
        let source = |name: &str| &units.iter().find(|u| u.name == name).unwrap().source;
        let crate::compose::Source::Bundle { dir, snapshot, .. } = source("dc") else {
            panic!("{:?}", source("dc"));
        };
        assert_eq!(*dir, std::fs::canonicalize(from.join("dc")).unwrap());
        assert!(*snapshot);
        // No snapshot of its own, or a machine: it boots its image.
        for name in ["member", "desktop"] {
            let crate::compose::Source::Bundle { dir, snapshot, .. } = source(name) else {
                panic!("{:?}", source(name));
            };
            assert_eq!(*dir, PathBuf::from("/b/win"));
            assert!(!*snapshot);
        }
        assert!(matches!(source("web"), crate::compose::Source::Image(_)));
        let _ = std::fs::remove_dir_all(&from);
    }

    #[test]
    fn a_windows_service_is_no_primary() {
        let mut units = crate::compose::parse(
            "services:\n  win:\n    image: w\n  web:\n    image: x\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let win = units.iter().position(|u| u.name == "win").unwrap();
        units[win].source = crate::compose::Source::Bundle {
            dir: PathBuf::from("/b/win"),
            command: None,
            snapshot: false,
            machine: false,
        };
        assert!(resolve_primary(&units, "web").is_ok());
        let err = resolve_primary(&units, "win").unwrap_err();
        assert!(format!("{err:#}").contains("sibling only"), "{err:#}");
    }

    #[test]
    fn nesting_ors_the_request_with_the_primary_service_marker() {
        let units = crate::compose::parse(
            "services:\n\
             \x20 builder:\n    image: b\n    x-virtkit: { nested: true }\n\
             \x20 web:\n    image: w\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let idx = |n: &str| Some(units.iter().position(|u| u.name == n).unwrap());
        let marker = |n: Option<usize>| primary_nested_marker(&units, n);
        // either side asking is enough, and neither asking leaves it off
        assert!(!effective_nested(false, marker(idx("web"))));
        assert!(effective_nested(true, marker(idx("web"))));
        assert!(effective_nested(false, marker(idx("builder"))));
        assert!(effective_nested(true, marker(idx("builder"))));
        // no primary (compose up): a nesting sibling is its own boot's business, not the
        // primary spec's — this is the case a refactor is likeliest to conflate
        assert!(!marker(None));
        assert!(!effective_nested(false, marker(None)));
    }

    #[test]
    fn nics_ranks_the_flag_over_the_primary_service_marker() {
        let units = crate::compose::parse(
            "services:\n\
             \x20 appliance:\n    image: a\n    x-virtkit: { nics: 3 }\n\
             \x20 web:\n    image: w\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let idx = |n: &str| Some(units.iter().position(|u| u.name == n).unwrap());
        // the primary service's declaration when the flag is silent
        assert_eq!(effective_nics(None, &units, idx("appliance")), 3);
        assert_eq!(effective_nics(None, &units, idx("web")), 1);
        // ranked, not ORed: an explicit flag wins in both directions
        assert_eq!(effective_nics(Some(2), &units, idx("appliance")), 2);
        assert_eq!(effective_nics(Some(1), &units, idx("appliance")), 1);
        assert_eq!(effective_nics(Some(4), &units, idx("web")), 4);
        // no primary (a bare `vk run`, or compose up): one NIC unless the flag says more
        assert_eq!(effective_nics(None, &units, None), 1);
        assert_eq!(effective_nics(Some(2), &units, None), 2);
    }

    #[test]
    fn init_argv_ranks_the_flag_over_the_primary_service_marker() {
        let units = crate::compose::parse(
            "services:\n\
             \x20 appliance:\n    image: a\n    x-virtkit: { init: image, init_argv: [/sbin/init, -s] }\n\
             \x20 web:\n    image: w\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let unit = |n: &str| units.iter().find(|u| u.name == n);
        let args = |init, argv: &[&str]| RunArgs {
            init,
            init_argv: argv.iter().map(|a| a.to_string()).collect(),
            ..RunArgs::default()
        };
        let init = |r: Result<vk_core::runcfg::Handoff>| r.unwrap().init;
        // the primary service's argv when the flag is silent, the flag's when it is not
        let silent = args(InitSource::Default, &[]);
        assert_eq!(
            init(effective_handoff(
                &silent,
                unit("appliance"),
                primary_init(&silent, unit("appliance"))
            )),
            ["/sbin/init", "-s"]
        );
        let flag = args(InitSource::Default, &["/lib/systemd/systemd", "a b"]);
        assert_eq!(
            init(effective_handoff(
                &flag,
                unit("appliance"),
                primary_init(&flag, unit("appliance"))
            )),
            ["/lib/systemd/systemd", "a b"]
        );
        // the flag needs an image init, from --init or the marker
        assert!(
            init(effective_handoff(
                &silent,
                unit("web"),
                primary_init(&silent, unit("web"))
            ))
            .is_empty()
        );
        let err = effective_handoff(&flag, unit("web"), primary_init(&flag, unit("web")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--init-argv needs `init: image`"), "{err}");
        let image = args(InitSource::Image, &["/sbin/init"]);
        assert_eq!(
            init(effective_handoff(&image, None, primary_init(&image, None))),
            ["/sbin/init"]
        );
        // an --init that moves the primary off its image init leaves its argv nowhere to go
        let moved = args(InitSource::Entrypoint, &[]);
        let err = effective_handoff(
            &moved,
            unit("appliance"),
            primary_init(&moved, unit("appliance")),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("x-virtkit.init_argv needs `init: image`"),
            "{err}"
        );
    }

    #[test]
    fn login_env_ranks_the_flag_over_the_primary_service_marker() {
        use vk_core::runcfg::LoginEnv;
        let units = crate::compose::parse(
            "services:\n\
             \x20 appliance:\n    image: a\n    x-virtkit: { init: image, login_env: [MARK] }\n\
             \x20 web:\n    image: w\n    x-virtkit: { init: image }\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let unit = |n: &str| units.iter().find(|u| u.name == n);
        let args = |login_env| RunArgs {
            login_env,
            ..RunArgs::default()
        };
        let mark = Some(LoginEnv::Names(vec!["MARK".into()]));
        let none = Some(LoginEnv::Names(Vec::new()));
        let all = Some(LoginEnv::All);
        let silent = args(None);
        assert_eq!(effective_login_env(&silent, unit("appliance")), mark);
        assert_eq!(effective_login_env(&silent, unit("web")), None);
        assert_eq!(effective_login_env(&silent, None), None);
        for flag in [all, none] {
            let args = args(flag.clone());
            for primary in [unit("appliance"), unit("web"), None] {
                assert_eq!(effective_login_env(&args, primary), flag);
            }
        }
    }

    #[test]
    fn a_session_config_holds_what_login_shells_recover() {
        use vk_core::runcfg::{LoginEnv, RunConfig};
        let env = [("PATH".to_string(), "/image/bin".to_string())];
        let login_env = Some(LoginEnv::Names(vec!["MARK".into()]));
        let cfg = session_config(&env, "app", &login_env);
        assert_eq!((&cfg.env[..], &*cfg.user), (&env[..], "app"));
        assert_eq!(cfg.login_env, login_env);
        // As the --ram boot writes it for the guest.
        let dir = std::env::temp_dir().join(format!("vk-session-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let scratch = scratch_boot_config(&dir, &cfg).unwrap();
        let written = std::fs::read_to_string(&scratch.path).unwrap();
        assert_eq!(RunConfig::from_json(&written).unwrap(), cfg);
        drop(scratch);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_ranks_the_flag_over_the_primary_service_marker() {
        let units = crate::compose::parse(
            "services:\n\
             \x20 appliance:\n    image: a\n    x-virtkit: { init: image, prepare: /setup.sh }\n\
             \x20 web:\n    image: w\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let unit = |n: &str| units.iter().find(|u| u.name == n);
        let args = |init, prepare: &[&str]| RunArgs {
            init,
            prepare: prepare.iter().map(|a| a.to_string()).collect(),
            ..RunArgs::default()
        };
        let resolve = |a: &RunArgs, u| effective_handoff(a, u, primary_init(a, u));
        let silent = args(InitSource::Default, &[]);
        assert_eq!(
            resolve(&silent, unit("appliance")).unwrap().prepare,
            ["/setup.sh"]
        );
        let flag = args(InitSource::Default, &["/other.sh", "--x"]);
        assert_eq!(
            resolve(&flag, unit("appliance")).unwrap().prepare,
            ["/other.sh", "--x"]
        );
        let err = resolve(&flag, unit("web")).unwrap_err().to_string();
        assert!(err.contains("--prepare needs `init: image`"), "{err}");
        let moved = args(InitSource::Entrypoint, &[]);
        let err = resolve(&moved, unit("appliance")).unwrap_err().to_string();
        assert!(
            err.contains("x-virtkit.prepare needs `init: image`"),
            "{err}"
        );
    }

    #[test]
    fn root_ranks_the_flag_over_the_primary_service_marker() {
        let units = crate::compose::parse(
            "services:\n\
             \x20 appliance:\n    image: a\n    x-virtkit: { init: image, root: ro }\n\
             \x20 web:\n    image: w\n",
            Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap();
        let unit = |n: &str| units.iter().find(|u| u.name == n);
        let args = |init, root| RunArgs {
            init,
            root,
            ..RunArgs::default()
        };
        let silent = args(InitSource::Default, None);
        assert_eq!(
            effective_root(
                &silent,
                unit("appliance"),
                primary_init(&silent, unit("appliance"))
            )
            .unwrap(),
            RootMode::Ro
        );
        assert_eq!(
            effective_root(&silent, unit("web"), primary_init(&silent, unit("web"))).unwrap(),
            RootMode::Rw
        );
        assert_eq!(
            effective_root(&silent, None, primary_init(&silent, None)).unwrap(),
            RootMode::Rw
        );
        // ranked, not ORed: an explicit rw wins over the marker's ro
        let rw = args(InitSource::Default, Some(RootMode::Rw));
        assert_eq!(
            effective_root(&rw, unit("appliance"), primary_init(&rw, unit("appliance"))).unwrap(),
            RootMode::Rw
        );
        let ro = args(InitSource::Image, Some(RootMode::Ro));
        assert_eq!(
            effective_root(&ro, None, primary_init(&ro, None)).unwrap(),
            RootMode::Ro
        );
        // read-only needs the image init, from --init or the marker
        let ro = args(InitSource::Default, Some(RootMode::Ro));
        let err = effective_root(&ro, unit("web"), primary_init(&ro, unit("web")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--root ro needs `init: image`"), "{err}");
        let moved = args(InitSource::Entrypoint, None);
        let err = effective_root(
            &moved,
            unit("appliance"),
            primary_init(&moved, unit("appliance")),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("`root: ro` needs `init: image`"), "{err}");
    }

    #[test]
    fn socket_volume_ports_run_up_from_the_base_and_stop_at_the_cap() {
        // The agent specification and VMM bridge share this port calculation.
        assert_eq!(socket_volume_port(0, "/g.sock").unwrap(), 1300);
        assert_eq!(socket_volume_port(1, "/g.sock").unwrap(), 1301);
        assert_eq!(
            socket_volume_port(MAX_SOCKET_VOLUMES - 1, "/g.sock").unwrap(),
            SOCKET_VOLUME_PORT_BASE + MAX_SOCKET_VOLUMES as u32 - 1
        );
        // The capped range ends below SSH (2222).
        assert!(SOCKET_VOLUME_PORT_BASE + MAX_SOCKET_VOLUMES as u32 <= SSH_VSOCK_PORT);
        // Reject indices beyond the cap.
        let err = socket_volume_port(MAX_SOCKET_VOLUMES, "/g.sock").unwrap_err();
        assert!(format!("{err:#}").contains("at most"), "{err:#}");
    }

    #[test]
    fn compose_build_units_merge_services_sharing_a_dockerfile() {
        // a + b share one context/Dockerfile (differ only by target) → one multi-target
        // unit (their common stages build once); c's context differs, d is a pulled image →
        // each its own unit. e matches a exactly but for a named context, which its plan reads
        // and a's does not, so it must not join their unit.
        let yaml = "services:\n\
             \x20 a:\n    build:\n      context: ./ctx\n      target: sa\n\
             \x20 b:\n    build:\n      context: ./ctx\n      target: sb\n\
             \x20 c:\n    build:\n      context: ./other\n      target: sc\n\
             \x20 d:\n    image: redis:7\n\
             \x20 e:\n    build:\n      context: ./ctx\n      target: sa\n\
             \x20     additional_contexts:\n        tools: ./tools\n";
        let units = crate::compose::parse(yaml, Path::new("/base"), &|_| None, None).unwrap();
        let selected: Vec<usize> = (0..units.len()).collect();
        let built = compose_build_units(&[], &units, &selected, |_| None);
        assert_eq!(built.len(), 4, "a+b merge; c, d and e stand alone");
        // the merged unit carries both a and b as targets, by their stage selectors.
        let merged = built.iter().find(|u| u.targets.len() == 2).unwrap();
        let mut targets: Vec<(&str, &str)> = merged
            .targets
            .iter()
            .map(|t| (t.label.as_str(), t.selector.as_deref().unwrap()))
            .collect();
        targets.sort();
        assert_eq!(targets, [("a", "sa"), ("b", "sb")]);
        // exactly one unit is a pulled image (d).
        let images = built
            .iter()
            .filter(|u| matches!(u.input, crate::build::UnitInput::Image(_)))
            .count();
        assert_eq!(images, 1);
    }

    #[test]
    fn eager_build_selection_defers_profiled_builds_but_keeps_image_services() {
        // web: no profile → eager. extra: a build behind the `debug` profile → profiled-down,
        // deferred to on-demand start. img: an image service behind `debug` → can't build on
        // demand, so it must be materialized up front regardless.
        let yaml = "services:\n\
             \x20 web:\n    build: ./web\n\
             \x20 extra:\n    build: ./extra\n    profiles: [debug]\n\
             \x20 img:\n    image: redis:7\n    profiles: [debug]\n";
        let units = crate::compose::parse(yaml, Path::new("/base"), &|_| None, None).unwrap();
        let idx = |n: &str| units.iter().position(|u| u.name == n).unwrap();
        let order = crate::compose::boot_order(&units).unwrap();
        // no active profiles, no --primary: the profile-enabled set boots.
        let on = crate::compose::enabled(&units, &[]);
        let selected = eager_build_selection(&units, &order, None, &on);

        assert!(
            selected.contains(&idx("web")),
            "an eager service is built up front"
        );
        assert!(
            selected.contains(&idx("img")),
            "an image: service is always materialized — it can't build on demand"
        );
        assert!(
            !selected.contains(&idx("extra")),
            "a profiled-down build: service is deferred to its first `vk service up`"
        );
        // Never a subset of the eager boot set: everything `on` boots, so everything `on`
        // must be built up front.
        assert!(
            (0..units.len()).all(|i| !on[i] || selected.contains(&i)),
            "selected must cover the whole eager start set"
        );
    }

    #[test]
    fn compose_build_selection_scopes_by_profile_and_primary() {
        // dev depends on redis+mysql; runner is behind the `runner` profile; cache is an
        // image service behind `debug`. Mirrors the wab dev-LAN shape.
        let yaml = "services:\n\
             \x20 dev:\n    build: ./dev\n    depends_on: [redis, mysql]\n\
             \x20 redis:\n    build: ./redis\n\
             \x20 mysql:\n    build: ./mysql\n\
             \x20 runner:\n    build: ./runner\n    profiles: [runner]\n\
             \x20 cache:\n    image: redis:7\n    profiles: [debug]\n";
        let units = crate::compose::parse(yaml, Path::new("/base"), &|_| None, None).unwrap();
        let idx = |n: &str| units.iter().position(|u| u.name == n).unwrap();
        let names = |sel: Vec<usize>| {
            let mut v: Vec<&str> = sel.iter().map(|&i| units[i].name.as_str()).collect();
            v.sort();
            v
        };

        // No --profile / --primary: the profile-enabled set — every service with no profile
        // (dev, redis, mysql) plus always-materialized image services (cache), but NOT the
        // profiled-down build services (runner). This is what a `vk run --compose` boots.
        let sel = compose_build_selection(&units, &[], None).unwrap();
        assert_eq!(names(sel.clone()), ["cache", "dev", "mysql", "redis"]);
        assert!(
            !sel.contains(&idx("runner")),
            "a profiled build service is not built by default"
        );

        // --primary dev: the boot set — dev + its closure (redis, mysql) + image services
        // (cache), but NOT the profiled-down build service `runner`.
        let sel = compose_build_selection(&units, &[], Some("dev")).unwrap();
        assert_eq!(names(sel.clone()), ["cache", "dev", "mysql", "redis"]);
        assert!(
            !sel.contains(&idx("runner")),
            "a profiled build service is deferred"
        );

        // --profile runner (no primary): the enabled set now includes runner, plus the
        // always-materialized image service.
        let sel = compose_build_selection(&units, &["runner".to_string()], None).unwrap();
        assert!(sel.contains(&idx("runner")) && sel.contains(&idx("cache")));

        // --primary on a profiled build service builds it (plus its closure, which is empty
        // here) and the image services — no profile needed to reach it as the primary.
        let sel = compose_build_selection(&units, &[], Some("runner")).unwrap();
        assert_eq!(names(sel), ["cache", "runner"]);

        // An unknown --profile matches no service, so it is a silent no-op: the selection is
        // exactly the default profile-enabled set, not an error.
        let sel = compose_build_selection(&units, &["nope".to_string()], None).unwrap();
        assert_eq!(names(sel), ["cache", "dev", "mysql", "redis"]);

        // An unknown --primary is a clear error, not a silent empty build.
        assert!(compose_build_selection(&units, &[], Some("nope")).is_err());
    }

    /// The primary's service exec needs a state dir no guest share can write: one in a
    /// read-write volume or under the `--workdir` is refused, with the way out named, and so is
    /// a share at or under an entry vk keeps there — a service's directory, the root image —
    /// however it is spelled or reached. Any other share below it, such as `vk dev`'s managed
    /// storage, is allowed.
    #[test]
    fn service_exec_refuses_a_guest_writable_state_dir() {
        let t = crate::qga::testutil::TempDir::new("service-exec-state");
        let repo = t.0.join("repo");
        let state = repo.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let rw = crate::compose::parse_volume(
            &format!("{}:/workdir:rw", repo.display()),
            Path::new("/b"),
        )
        .unwrap()
        .unwrap();
        let err = check_service_exec_state_dir(&state, [&rw], None).unwrap_err();
        assert!(format!("{err:#}").contains("--no-service-exec"), "{err:#}");
        assert!(check_service_exec_state_dir(&state, [], Some(repo.as_path())).is_err());
        assert!(check_service_exec_state_dir(&state, [], None).is_ok());
        let elsewhere = t.0.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        assert!(check_service_exec_state_dir(&elsewhere, [&rw], Some(repo.as_path())).is_ok());
        // A share inside the state dir — a service's own directory, say — is refused too.
        std::fs::create_dir_all(elsewhere.join("svc-db")).unwrap();
        let inside = crate::compose::parse_volume(
            &format!("{}:/db:rw", elsewhere.join("svc-db").display()),
            Path::new("/b"),
        )
        .unwrap()
        .unwrap();
        let err = check_service_exec_state_dir(&elsewhere, [&inside], None).unwrap_err();
        assert!(format!("{err:#}").contains("/db"), "{err:#}");
        let svc = elsewhere.join("svc-db");
        assert!(check_service_exec_state_dir(&elsewhere, [], Some(svc.as_path())).is_err());
        std::fs::create_dir_all(elsewhere.join("svc-db/data")).unwrap();
        let deeper = elsewhere.join("svc-db/data");
        assert!(check_service_exec_state_dir(&elsewhere, [], Some(deeper.as_path())).is_err());
        let rw_at = |host: &Path| {
            crate::compose::parse_volume(&format!("{}:/x:rw", host.display()), Path::new("/b"))
                .unwrap()
                .unwrap()
        };
        let in_svc = rw_at(&deeper);
        let err = check_service_exec_state_dir(&elsewhere, [&in_svc], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("svc-db in the state dir"),
            "{err:#}"
        );
        // A name that resolves to a service's directory is that directory.
        std::os::unix::fs::symlink("svc-db", elsewhere.join("link")).unwrap();
        let alias = rw_at(&elsewhere.join("link"));
        let err = check_service_exec_state_dir(&elsewhere, [&alias], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("svc-db in the state dir"),
            "{err:#}"
        );
        // What a case-insensitive filesystem would take for `svc-db`.
        std::fs::create_dir_all(elsewhere.join("SVC-db")).unwrap();
        let upper = rw_at(&elsewhere.join("SVC-db"));
        let err = check_service_exec_state_dir(&elsewhere, [&upper], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("SVC-db in the state dir"),
            "{err:#}"
        );
        // A single file the host keeps there: the guest would rewrite the image it boots.
        std::fs::write(elsewhere.join("root.qcow2"), "").unwrap();
        let image = rw_at(&elsewhere.join("root.qcow2"));
        let err = check_service_exec_state_dir(&elsewhere, [&image], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("share it read-only or not at all"),
            "{err:#}"
        );
        assert!(
            !format!("{err:#}").contains("--state-dir outside"),
            "{err:#}"
        );
        // …and so would a `disk` volume backed by it.
        let disk = crate::compose::parse_volume(
            &format!("{}:/dev/vdb:disk", elsewhere.join("root.qcow2").display()),
            Path::new("/b"),
        )
        .unwrap()
        .unwrap();
        let err = check_service_exec_state_dir(&elsewhere, [&disk], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("root.qcow2 in the state dir"),
            "{err:#}"
        );
        // A backing file yet to be created is checked by the name it will have.
        let fresh = |name: &str| {
            crate::compose::parse_volume(
                &format!("{}:/dev/vdc:disk", elsewhere.join(name).display()),
                Path::new("/b"),
            )
            .unwrap()
            .unwrap()
        };
        assert!(check_service_exec_state_dir(&elsewhere, [&fresh("net.bytes")], None).is_err());
        assert!(check_service_exec_state_dir(&elsewhere, [&fresh("data.qcow2")], None).is_ok());
        // …its parent directories too, as the boot creates them, a `..` in them included.
        assert!(check_service_exec_state_dir(&elsewhere, [&fresh("vols/pg.qcow2")], None).is_ok());
        let err = check_service_exec_state_dir(&elsewhere, [&fresh("svc-x/new/pg.qcow2")], None)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("svc-x in the state dir"),
            "{err:#}"
        );
        // A `..` past a name the boot would create steps back onto what is there.
        let mut back = fresh("vols/pg.qcow2");
        back.host = elsewhere.join("new/../svc-y/pg.qcow2");
        let err = check_service_exec_state_dir(&elsewhere, [&back], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("svc-y in the state dir"),
            "{err:#}"
        );
        // A dangling symlink names something other than what it would create.
        std::os::unix::fs::symlink("nowhere", elsewhere.join("dangling.qcow2")).unwrap();
        assert!(
            check_service_exec_state_dir(&elsewhere, [&fresh("dangling.qcow2")], None).is_err()
        );
        // A socket hands the guest whatever listens there.
        let socket = crate::compose::parse_volume(
            &format!("{}:/g.sock:socket", elsewhere.join("vsock.sock").display()),
            Path::new("/b"),
        )
        .unwrap()
        .unwrap();
        let err = check_service_exec_state_dir(&elsewhere, [&socket], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("vsock.sock in the state dir"),
            "{err:#}"
        );
        // `vk dev`'s own files there: the allowlist the switch follows, the wrapper it runs.
        for name in ["egress.json", "host-exec-wrapper"] {
            std::fs::write(elsewhere.join(name), "").unwrap();
            let err =
                check_service_exec_state_dir(&elsewhere, [&rw_at(&elsewhere.join(name))], None)
                    .unwrap_err();
            assert!(
                format!("{err:#}").contains(&format!("{name} in the state dir")),
                "{err:#}"
            );
        }
        // Any other share below the state dir — `vk dev`'s managed storage, say — reaches no
        // service: the guest cannot add or replace a `svc-*` entry through it.
        std::fs::create_dir_all(elsewhere.join("editor/vscode-server")).unwrap();
        let managed = crate::compose::parse_volume(
            &format!(
                "{}:/home/dev/.vscode-server:rw",
                elsewhere.join("editor/vscode-server").display()
            ),
            Path::new("/b"),
        )
        .unwrap()
        .unwrap();
        assert!(check_service_exec_state_dir(&elsewhere, [&managed], None).is_ok());
        std::fs::create_dir_all(elsewhere.join("vscode-server")).unwrap();
        let named_like = elsewhere.join("vscode-server");
        assert!(check_service_exec_state_dir(&elsewhere, [], Some(named_like.as_path())).is_ok());
        // Allow a project volume under `volumes/`. Reject a bind at the same path
        // and a symlink to another reserved entry.
        let mut volume = fresh("volumes/data.qcow2");
        assert!(check_service_exec_state_dir(&elsewhere, [&volume], None).is_err());
        volume.named = Some(crate::compose::NamedVolume {
            name: "data".into(),
            shared: false,
            external: false,
        });
        check_service_exec_state_dir(&elsewhere, [&volume], None).unwrap();
        std::fs::create_dir_all(elsewhere.join("volumes")).unwrap();
        std::os::unix::fs::symlink("../root.qcow2", elsewhere.join("volumes/data.qcow2")).unwrap();
        let err = check_service_exec_state_dir(&elsewhere, [&volume], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("root.qcow2 in the state dir"),
            "{err:#}"
        );
        // A dangling symlink on the way is an error too, not a name to check.
        std::os::unix::fs::symlink("nowhere", elsewhere.join("gone")).unwrap();
        assert!(check_service_exec_state_dir(&elsewhere, [&fresh("gone/pg.qcow2")], None).is_err());
    }

    /// Check the primary and its dependencies together. Ignore services left down.
    #[test]
    fn a_named_volume_the_primary_shares_with_a_sibling_is_refused() {
        let load = |depends: &str| {
            let yaml = format!(
                "services:\n  app:\n    image: x\n    volumes: [v:/d]\n{depends}\
                 \x20 db:\n    image: x\n    volumes: [v:/d]\nvolumes:\n  v:\n"
            );
            crate::compose::parse(&yaml, Path::new("/p"), &|_| None, None).unwrap()
        };
        let alone = load("");
        check_services(&alone, Some("app"), &[], None).unwrap();
        assert!(check_services(&alone, None, &[], None).is_err());
        let needed = load("    depends_on: [db]\n");
        let err = check_services(&needed, Some("app"), &[], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("both services app and db"),
            "{err:#}"
        );
    }

    /// vk-compose cannot depend on vk-registry, but both must resolve the same data directory.
    #[test]
    fn the_hosts_named_volumes_are_kept_in_the_data_directory() {
        assert_eq!(
            crate::compose::host_volumes_dir(),
            vk_registry::cachehome::data_base().map(|d| d.join("volumes"))
        );
    }

    /// Nothing checked may reach the state dir through a name below another writable share
    /// there, nor may the state dir itself be reached through one: the boot and a socket's
    /// forward follow the path as given, so the guest could repoint that name at `../svc-db`
    /// once booted.
    #[test]
    fn service_exec_refuses_a_path_through_a_writable_share() {
        let t = crate::qga::testutil::TempDir::new("service-exec-through");
        let state = t.0.join("state");
        std::fs::create_dir_all(state.join("store/nested")).unwrap();
        std::fs::create_dir_all(state.join("sockets")).unwrap();
        let volume = |spec: String| {
            crate::compose::parse_volume(&spec, Path::new("/b"))
                .unwrap()
                .unwrap()
        };
        let store = volume(format!("{}:/data:rw", state.join("store").display()));
        let below = |spec: &str| volume(format!("{}{spec}", state.join("store").display()));
        let refused = |volumes: &[&crate::compose::Volume], workdir: Option<&Path>| {
            let err =
                check_service_exec_state_dir(&state, volumes.iter().copied(), workdir).unwrap_err();
            assert!(format!("{err:#}").contains("swap a directory"), "{err:#}");
        };
        for inner in [
            below("/app.sock:/run/app.sock:socket"),
            below("/vols/pg.qcow2:/dev/vdd:disk"),
            below("/nested:/nested:rw"),
        ] {
            refused(&[&store, &inner], None);
            assert!(check_service_exec_state_dir(&state, [&inner], None).is_ok());
        }
        refused(
            &[&below("/app.sock:/run/app.sock:socket")],
            Some(state.join("store").as_path()),
        );
        // A name below it that ends elsewhere: a link the guest planted in an earlier boot.
        std::os::unix::fs::symlink("../sockets", state.join("store/run")).unwrap();
        let via_link = below("/run/app.sock:/run/app.sock:socket");
        assert!(check_service_exec_state_dir(&state, [&via_link], None).is_ok());
        refused(&[&store, &via_link], None);
        // …reached through a host symlink, which only its target's walk passes through.
        let alias = t.0.join("alias");
        std::os::unix::fs::symlink(state.join("store/run"), &alias).unwrap();
        let via_alias = volume(format!("{}/app.sock:/run/app.sock:socket", alias.display()));
        refused(&[&store, &via_alias], None);
        // A read-only share of the outer directory gives the guest nothing to swap.
        let store_ro = volume(format!("{}:/data:ro", state.join("store").display()));
        let sock = below("/app.sock:/run/app.sock:socket");
        assert!(check_service_exec_state_dir(&state, [&store_ro, &sock], None).is_ok());
        // A `..` past a name the boot would create, back onto a link to a service.
        std::fs::create_dir_all(state.join("svc-db")).unwrap();
        std::os::unix::fs::symlink("svc-db", state.join("to-svc")).unwrap();
        let mut back = below("/vols/pg.qcow2:/dev/vdd:disk");
        back.host = state.join("new/../to-svc/x/pg.qcow2");
        let err = check_service_exec_state_dir(&state, [&back], None).unwrap_err();
        assert!(
            format!("{err:#}").contains("svc-db in the state dir"),
            "{err:#}"
        );
        // The state dir itself, given through a link in the --workdir: the host would follow
        // it to `svc-*` wherever the guest repointed it.
        let repo = t.0.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::os::unix::fs::symlink(&t.0, repo.join("l")).unwrap();
        let through = repo.join("l/state");
        let err = check_service_exec_state_dir(&through, [], Some(repo.as_path())).unwrap_err();
        assert!(format!("{err:#}").contains("repoint a name"), "{err:#}");
        assert!(check_service_exec_state_dir(&through, [], None).is_ok());
    }

    /// `walk_to_be` ends where the kernel's lookup, or creating what is missing, would, and
    /// records every location it passes, a symlink's target included.
    #[test]
    fn walk_to_be_follows_the_path_as_given() {
        let t = crate::qga::testutil::TempDir::new("walk-to-be");
        let d = std::fs::canonicalize(&t.0).unwrap();
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::create_dir_all(d.join("svc-db")).unwrap();
        let link = |target: &Path, name: &str| std::os::unix::fs::symlink(target, d.join(name));
        link(Path::new("svc-db"), "to-svc").unwrap();
        link(Path::new("a/b"), "inner").unwrap();
        link(Path::new("inner/.."), "up").unwrap();
        link(Path::new("to-svc"), "chain").unwrap();
        link(&d.join("a"), "absolute").unwrap();
        link(Path::new("nowhere"), "dangling").unwrap();
        link(Path::new("loop"), "loop").unwrap();
        let walk = |p: &str| walk_to_be(&d.join(p));
        // Nested links, each hop recorded.
        let (end, way) = walk("chain/x").unwrap();
        assert_eq!(end, d.join("svc-db/x"));
        assert!(way.contains(&d.join("to-svc")), "{way:?}");
        // A target ending in `..` steps back from where the target led, not lexically.
        assert_eq!(walk("up/b/new").unwrap().0, d.join("a/b/new"));
        assert_eq!(walk("absolute/b").unwrap().0, d.join("a/b"));
        // A missing tail after a link, and a `..` back out of a missing name onto a link.
        assert_eq!(walk("inner/new/f").unwrap().0, d.join("a/b/new/f"));
        assert_eq!(walk("new/../to-svc/x").unwrap().0, d.join("svc-db/x"));
        assert!(walk("new/../dangling/x").is_err());
        assert!(walk("dangling").is_err());
        assert!(walk("loop/x").is_err());
    }

    #[test]
    fn host_state_entries_are_named_whatever_the_case() {
        for name in [
            "svc-db",
            "SVC-db",
            "root.qcow2",
            "Root.QCOW2.json",
            "vsock.sock",
            "vsock.sock_1024",
            "socket-fwd-8080.log",
            "disk0.qcow2",
            "disk12.qcow2.tmp",
            "egress-audit.log",
            "ssh-config",
            "volumes",
            ".0123456789abcdef",
            // staging siblings
            "root.qcow2.tmp",
            "root.qcow2.raw.tmp",
            "vmgenid.tmp",
            "System-UUID.TMP",
            "net.bytes.tmp",
            // `vk dev`'s own files
            "dev.json",
            "Egress.json",
            "host-exec-wrapper",
            "compose-booted.json",
            "not-ready.lock",
            "ssh-agent-allow",
            // a casefold directory's Unicode folding could take it for `svc-db`
            "\u{17f}vc-db",
        ] {
            assert!(is_host_state_entry(OsStr::new(name)), "{name}");
        }
        for name in [
            "vscode-server",
            "editor",
            "data.qcow2",
            "disk.qcow2",
            "diskx.qcow2",
            "disk0.raw",
            "svc",
            "editor.tmp",
            "root.raw.tmp",
            "vmgenid.raw",
        ] {
            assert!(!is_host_state_entry(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn host_exec_serve_args_gate_the_wrapper() {
        let listen = Path::new("/run/vsock.sock_1100");
        // no wrapper: a bare unrestricted serve, no --exec-wrapper* flags
        assert_eq!(
            host_exec_serve_args(listen, None, &["LC_*".into()], None),
            ["-s", "/run/vsock.sock_1100", "serve"].map(OsString::from)
        );
        // a wrapper carries its client-env globs through; none without it
        assert_eq!(
            host_exec_serve_args(
                listen,
                Some(Path::new("/opt/allow")),
                &["LC_*".into(), "TERM".into()],
                None,
            ),
            [
                "-s",
                "/run/vsock.sock_1100",
                "serve",
                "--exec-wrapper",
                "/opt/allow",
                "--exec-wrapper-env",
                "LC_*",
                "--exec-wrapper-env",
                "TERM",
            ]
            .map(OsString::from)
        );
        // Service exec beside the wrapper: a command named `vk` goes to `vk service-exec`,
        // the guest's words after its `--`; nothing to route around without a wrapper.
        let vk_args = ["service-exec".into(), "/state/run".into(), "--".into()];
        let services = Some((Path::new("/usr/bin/vk"), vk_args.as_slice()));
        assert_eq!(
            host_exec_serve_args(listen, Some(Path::new("/opt/allow")), &[], services),
            [
                "-s",
                "/run/vsock.sock_1100",
                "serve",
                "--exec-wrapper",
                "/opt/allow",
                "--vk-wrapper",
                "/usr/bin/vk",
                "--vk-wrapper-arg",
                "service-exec",
                "--vk-wrapper-arg",
                "/state/run",
                "--vk-wrapper-arg",
                "--",
                "--vk-wrapper-max-concurrent",
                "4",
            ]
            .map(OsString::from)
        );
        assert_eq!(
            host_exec_serve_args(listen, None, &[], services),
            ["-s", "/run/vsock.sock_1100", "serve"].map(OsString::from)
        );
    }

    /// Service exec comes with services, beside restricted host commands too, and not with
    /// a channel opened whole, --no-service-exec, or an image init.
    #[test]
    fn service_exec_comes_with_services_unless_the_channel_is_whole() {
        let base = RunArgs::default();
        assert!(wants_service_exec(&base, true));
        assert!(!wants_service_exec(&base, false));
        let restricted = RunArgs {
            host_exec: true,
            host_exec_wrapper: Some(PathBuf::from("/state/host-exec-wrapper")),
            ..RunArgs::default()
        };
        assert!(wants_service_exec(&restricted, true));
        assert!(!wants_service_exec(&restricted, false));
        let whole = RunArgs {
            host_exec: true,
            ..RunArgs::default()
        };
        assert!(!wants_service_exec(&whole, true));
        let off = RunArgs {
            no_service_exec: true,
            ..restricted
        };
        assert!(!wants_service_exec(&off, true));
        let image_init = RunArgs {
            init: InitSource::Image,
            ..RunArgs::default()
        };
        assert!(!wants_service_exec(&image_init, true));
    }

    #[test]
    fn status_poll_period_tracks_the_timeout_up_to_its_cap() {
        // A timeout shorter than the cap is polled at its own resolution, so the host does
        // not outlast the guest's watchdog by several times the timeout.
        assert_eq!(status_poll_period(Some(3)), Duration::from_secs(3));
        // Longer ones settle at the cap. 0 arms no watchdog, so there is no self-poweroff to
        // catch promptly and nothing bounds how late the host may notice; it polls slower.
        assert_eq!(status_poll_period(Some(1800)), Duration::from_secs(10));
        assert_eq!(status_poll_period(Some(0)), Duration::from_secs(60));
        // Never zero: the loop sleeps this between probes, so it must make progress.
        assert!(!status_poll_period(Some(0)).is_zero());
    }

    #[test]
    fn guest_command_execs_an_argv_and_runs_a_lone_word_in_a_shell() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let exec = |v: &[&str]| GuestCommand::Exec(s(v));
        // multiple arguments pass through unchanged, including `sh -c '…'`.
        assert_eq!(
            guest_command(&s(&["sh", "-c", "echo PING | nc redis 6390"]), &[], &[]),
            exec(&["sh", "-c", "echo PING | nc redis 6390"])
        );
        // without an entrypoint, one argument goes to the shell verbatim.
        assert_eq!(
            guest_command(&s(&["cd /x && make"]), &[], &[]),
            GuestCommand::Shell("cd /x && make".into())
        );
        // `docker run` prepends the entrypoint even for a single argument.
        assert_eq!(
            guest_command(&s(&["--version"]), &s(&["/app/bin"]), &[]),
            exec(&["/app/bin", "--version"])
        );
        assert_eq!(
            guest_command(
                &s(&["ls", "-l"]),
                &s(&["/entry", "-x"]),
                &s(&["/entry", "-x", "cmd"])
            ),
            exec(&["/entry", "-x", "ls", "-l"])
        );
        // a one-liner wins over the fallback.
        assert_eq!(
            guest_command(&s(&["make test"]), &[], &s(&["serve"])),
            GuestCommand::Shell("make test".into())
        );
        // with no trailing command, use the fallback argv. As in `docker run`, a lone
        // program name can contain literal spaces and shell operators.
        assert_eq!(
            guest_command(&[], &s(&["/entry"]), &s(&["/entry", "serve"])),
            exec(&["/entry", "serve"])
        );
        assert_eq!(
            guest_command(&[], &[], &s(&["cd /x && run"])),
            exec(&["cd /x && run"])
        );
        // With `--init entrypoint`, PID 1 runs the image command. Omitting both
        // entrypoint and fallback lets trailing commands run on their own and
        // leaves the shell probe as the default.
        assert_eq!(
            guest_command(&[], &[], &[]),
            GuestCommand::Shell(BOOT_INFO_PROBE.into())
        );
        assert_eq!(
            GuestCommand::Shell("ls".into()).into_argv(),
            s(&["sh", "-c", "ls"])
        );
    }

    #[test]
    fn guest_workdir_prefers_the_share_and_skips_the_root() {
        assert_eq!(guest_workdir("/app", false).as_deref(), Some("/app"));
        assert_eq!(guest_workdir("/app", true).as_deref(), Some(WORKDIR_MOUNT));
        assert_eq!(guest_workdir("/", false), None);
        assert_eq!(guest_workdir("", false), None);
        assert_eq!(guest_workdir("", true).as_deref(), Some(WORKDIR_MOUNT));
    }

    /// The exec request bypasses shell parsing, so it can carry any name the guest can set.
    #[test]
    fn guest_command_env_carries_every_entry_in_order() {
        let env = [("PATH", "/bin"), ("A_1", "x y"), ("my.var", "a=b")]
            .map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(
            guest_command_env(&env),
            ["PATH=/bin", "A_1=x y", "my.var=a=b"]
        );
    }

    #[test]
    fn quick_losses_pause_longer_each_time_then_end_the_run() {
        let quick = Duration::from_secs(1);
        let mut losses = QuickLosses::default();
        let pauses: Vec<u64> = (1..MAX_QUICK_LOSSES)
            .map(|_| losses.record(quick).unwrap().as_secs())
            .collect();
        assert_eq!(pauses, [1, 2, 4, 8]);
        let e = losses.record(quick).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the guest went away within 10s of the command's start 5 times in a row"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_pause_after_a_reboot_ends_early_on_a_stop() {
        let stopping = CancellationToken::new();
        let t = tokio::time::Instant::now();
        pause_after_reboot(Duration::ZERO, "reconnecting", &stopping).await;
        assert_eq!(t.elapsed(), Duration::ZERO);
        pause_after_reboot(Duration::from_secs(4), "reconnecting", &stopping).await;
        assert_eq!(t.elapsed(), Duration::from_secs(4));
        stopping.cancel();
        pause_after_reboot(Duration::from_secs(8), "reconnecting", &stopping).await;
        assert_eq!(t.elapsed(), Duration::from_secs(4));
    }

    /// Exactly `QUICK_LOSS` resets the count and incurs no delay.
    #[test]
    fn a_lasting_command_resets_the_quick_losses() {
        let mut losses = QuickLosses::default();
        for _ in 1..MAX_QUICK_LOSSES {
            losses.record(Duration::from_secs(1)).unwrap();
        }
        assert_eq!(losses.record(QUICK_LOSS).unwrap(), Duration::ZERO);
        assert_eq!(losses.record(Duration::from_secs(1)).unwrap().as_secs(), 1);
    }

    #[test]
    fn encode_ssh_keys_cmdline_shape() {
        // type + base64 survive; the comment is dropped; entries join on commas.
        let keys = [
            "ssh-ed25519 AAAAC3Nza me@host".to_string(),
            "ssh-rsa AAAAB3Nza".to_string(),
        ];
        assert_eq!(
            encode_ssh_keys(&keys).unwrap(),
            "ssh-ed25519:AAAAC3Nza,ssh-rsa:AAAAB3Nza"
        );
        // a bare word is not an OpenSSH `type base64` line.
        assert!(encode_ssh_keys(&["garbage".to_string()]).is_err());
    }

    #[test]
    fn parse_ssh_user_rejects_cmdline_breakers() {
        // portable login names pass through unchanged.
        assert_eq!(parse_ssh_user("dev").unwrap(), "dev");
        assert_eq!(parse_ssh_user("build-bot_1.0").unwrap(), "build-bot_1.0");
        // whitespace or `=` would corrupt the whitespace-split kernel cmdline.
        assert!(parse_ssh_user("").is_err());
        assert!(parse_ssh_user("foo bar").is_err());
        assert!(parse_ssh_user("a=b").is_err());
    }

    #[test]
    fn remove_stale_sockets_spares_caller_files() {
        let dir = std::env::temp_dir().join(format!("virtkit-stale-{}", std::process::id()));
        let svc = dir.join("svc-db");
        let deep = dir.join("data"); // non-svc subdir: not descended into
        std::fs::create_dir_all(&svc).unwrap();
        std::fs::create_dir_all(&deep).unwrap();
        use std::os::unix::net::UnixListener;
        let _a = UnixListener::bind(dir.join("vsock.sock")).unwrap();
        let _b = UnixListener::bind(svc.join("vsock.sock_4444")).unwrap();
        let _c = UnixListener::bind(deep.join("kept.sock")).unwrap();
        std::fs::write(dir.join("vsock.sock.notes"), "caller's").unwrap();
        remove_stale_sockets(&dir).unwrap();
        assert!(!dir.join("vsock.sock").exists());
        assert!(!svc.join("vsock.sock_4444").exists());
        assert!(deep.join("kept.sock").exists()); // non-svc dirs are not descended
        assert!(dir.join("vsock.sock.notes").exists()); // caller's file untouched
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_pubkeys_in_reads_standard_identities() {
        let dir = std::env::temp_dir().join(format!("virtkit-sshkeys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("id_ed25519.pub"), "ssh-ed25519 AAA me@host\n").unwrap();
        std::fs::write(dir.join("id_rsa.pub"), "").unwrap(); // empty file: skipped
        let keys = ssh_pubkeys_in(&dir);
        assert_eq!(keys, ["ssh-ed25519 AAA me@host".to_string()]);
        assert!(ssh_pubkeys_in(&dir.join("missing")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Boot a session with a read-only source disk, mount it in the guest with the
    /// agent's native `mount`, and read a file from it — the COPY --from primitive.
    /// Heavy (boots a microVM); run with the runtime paths:
    ///   VIRTKIT_T_KERNEL=… VIRTKIT_T_AGENT=… \
    ///   VIRTKIT_T_ROOT=<bootable ext4> VIRTKIT_T_DATA=<ext4 with /payload.txt> \
    ///   cargo test --target x86_64-unknown-linux-gnu -- --ignored mount_source_disk
    #[test]
    #[ignore]
    fn mount_source_disk() {
        let p = |k: &str| std::env::var_os(k).map(PathBuf::from).expect(k);
        let (kernel, agent, root, data) = (
            p("VIRTKIT_T_KERNEL"),
            p("VIRTKIT_T_AGENT"),
            p("VIRTKIT_T_ROOT"),
            p("VIRTKIT_T_DATA"),
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let s = boot_session(
                &kernel,
                &agent,
                &root,
                &crate::build::BuildNet::None,
                None,
                1,
                "1G",
                120,
                &[data],
                Default::default(), // chunk_dirs
                None,               // context
                None,               // tmp_disk
                None,               // scratch_disk
                None,               // image_kernel (--kernel=image)
                None,               // out_disk (--disk)
                None,               // audit_log
                None,               // bytes_log
                None,               // record
                None,               // cancel
                &Timings::new(),
            )
            .await
            .expect("boot_session");
            let mount = [
                "/usr/local/bin/vk-agent".to_string(),
                "mount".into(),
                "--ro".into(),
                "/dev/vdb".into(),
                "/mnt/src".into(),
            ];
            let sink = crate::guestexec::OutputSink::Inherit;
            assert_eq!(
                s.exec(&mount, None, &sink).await.unwrap(),
                0,
                "agent mount failed"
            );
            let read = [
                "sh".to_string(),
                "-c".into(),
                "grep -q MARKER-FROM-VDB /mnt/src/payload.txt".into(),
            ];
            assert_eq!(
                s.exec(&read, None, &sink).await.unwrap(),
                0,
                "reading source failed"
            );
            s.finish().await.unwrap();
        });
    }

    /// Stands in for a VMM: `cat`s the first disk — i.e. opens a boot medium by path.
    struct CatVmm;
    impl crate::vmm::Vmm for CatVmm {
        fn command(&self, spec: &crate::vmm::VmSpec) -> Result<Command> {
            let mut cmd = Command::new("cat");
            cmd.arg(&spec.disks[0].path);
            Ok(cmd)
        }
        fn name(&self) -> &'static str {
            "cat"
        }
    }

    /// The spec of a [`CatVmm`] in `dir` whose first disk is `medium`.
    fn cat_spec(dir: &Path, medium: &Path) -> crate::vmm::VmSpec {
        crate::vmm::VmSpec {
            kernel: "/dev/null".into(),
            cmdline: String::new(),
            disks: vec![crate::vmm::Disk {
                path: medium.to_path_buf(),
                format: crate::vmm::DiskFormat::Raw,
                readonly: true,
                dirty_control_socket: None,
                sync: crate::vmm::DiskSync::Full,
            }],
            initramfs: None,
            shares: Vec::new(),
            vsock_ports: Vec::new(),
            cpus: 1,
            mem: "1G".into(),
            net: crate::vmm::Net::None,
            nics: Vec::new(),
            balloon: false,
            balloon_sizing: false,
            serial_log: dir.join(CONSOLE_LOG),
            console_serial: false,
            pmu: false,
            nested: false,
            pass_fds: Vec::new(),
            chunk_dirs: Default::default(),
            chunk_fds: Vec::new(),
            proc_name: "vk:test".into(),
            reboot: false,
            numa: crate::numa::Numa::Auto,
            guest_agent: None,
            rng: true,
            hyperv: false,
            vm_generation_id: None,
            system_uuid: None,
            system_serial: None,
            uefi_vars: None,
            tpm_state: None,
            usb: Vec::new(),
            serial_input: None,
            control: crate::vmm::vm_control_socket(dir),
            restore_from: None,
            boot_disk: None,
            bios: false,
            bios_cdroms: Vec::new(),
            bios_cdroms_kept: false,
            bios_nt5: false,
            display: None,
            cdroms: Vec::new(),
        }
    }

    #[test]
    fn a_guest_with_too_little_memory_for_its_initramfs_is_refused() {
        let dir = vk_testtmp::Scratch::dir("boot-mem");
        let medium = dir.join("initramfs.cpio");
        let size = |mib: u64| {
            let file = std::fs::File::create(&medium).unwrap();
            file.set_len(mib << 20).unwrap();
        };
        let boot_on = |kernel: &Path, mem: &str| {
            let mut spec = cat_spec(&dir, Path::new("/dev/null"));
            spec.kernel = kernel.into();
            spec.initramfs = Some(medium.clone());
            spec.mem = mem.into();
            spawn_vmm(&CatVmm, &spec, crate::prio::Prio::Normal)
                .map(|mut child| child.wait().unwrap())
        };
        // An empty modules trailer identifies vk's kernel.
        let own = dir.join("vmlinux");
        std::fs::write(&own, format!("VKMODULES2 {:016x} {:016x}\n", 0, 0)).unwrap();
        let boot = |mem: &str| boot_on(&own, mem);
        // Test the measured failure and boot thresholds for release and debug agents.
        size(8);
        let err = format!("{:#}", boot("48M").unwrap_err());
        assert!(err.contains("at least 50M"), "{err}");
        assert!(boot("50M").unwrap().success());
        size(45);
        let err = format!("{:#}", boot("94M").unwrap_err());
        assert!(err.contains("at least 96M"), "{err}");
        assert!(boot("96M").unwrap().success());
        // Another kernel may need less.
        let other = dir.join("vmlinuz");
        std::fs::write(&other, "another kernel").unwrap();
        assert!(boot_on(&other, "94M").unwrap().success());
    }

    // A scratch fd listed in pass_fds must survive the exec at the same number, so the
    // spawned VMM can open its /proc/self/fd/<n> path (the fd is CLOEXEC otherwise).
    #[test]
    fn pass_fds_survive_exec() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vk-passfd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut medium = crate::scratch::scratch(&dir, "medium").unwrap();
        medium.file.write_all(b"boot medium").unwrap();
        let mut spec = cat_spec(&dir, &medium.path);
        spec.pass_fds = vec![medium.fd()];
        let mut child = spawn_vmm(&CatVmm, &spec, crate::prio::Prio::Normal).unwrap();
        assert!(child.wait().unwrap().success());
        let out = std::fs::read(spec.serial_log.with_extension("vmm.log")).unwrap();
        assert_eq!(out, b"boot medium");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A session directory is created private, and whatever already holds its predictable
    /// name — a directory, or a symlink to one someone else controls — is not used.
    #[test]
    fn a_session_dir_is_private_and_never_one_planted_for_it() {
        use std::os::unix::fs::MetadataExt;

        let base = std::env::temp_dir().join(format!("vk-session-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let predicted = base.join(format!("virtkit-session-{}-stage", std::process::id()));
        let private = |p: &Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            m.file_type().is_dir() && m.mode() & 0o777 == 0o700
        };

        // Free: created at the predicted name, 0700.
        let made = private_session_dir(&base, "stage").unwrap().keep();
        assert_eq!(made, predicted);
        assert!(private(&made));
        // Taken (here by an earlier session with this pid; a planter's dir is the same
        // case): another name, private.
        let again = private_session_dir(&base, "stage").unwrap().keep();
        assert_ne!(again, predicted);
        assert!(private(&again));
        let name = again.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with(&format!("virtkit-session-{}-stage-", std::process::id())));

        // Planted as a symlink to somewhere the planter controls: not followed.
        std::fs::remove_dir(&predicted).unwrap();
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &predicted).unwrap();
        let third = private_session_dir(&base, "stage").unwrap().keep();
        assert_ne!(third, predicted);
        assert!(private(&third));
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        let me = std::fs::metadata(&base).unwrap().uid();
        assert_eq!(std::fs::metadata(&third).unwrap().uid(), me);

        // Dropped before a session keeps it, as on a failed boot: removed.
        let dropped = base.join(
            private_session_dir(&base, "stage")
                .unwrap()
                .file_name()
                .unwrap(),
        );
        assert!(!dropped.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A run holds the nearest marked state dir at or above its own, and inside a base the
    /// base's direct child too; outside the bases nothing further up, never `$HOME`, and with
    /// nothing marked its own dir.
    #[test]
    fn a_state_dir_is_held_by_the_state_dir_it_is_in() {
        let t = crate::testutil::scratch("holding");
        let canon = |p: &Path| crate::vms::canonical(p);
        let bases = [t.0.join("dev"), t.0.join("run")];
        let held = |d: &Path| holding_state_dirs_in(d, &bases, None);
        let nested = t.0.join("dev/env-1/cache/vm");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(t.0.join("run/r-1")).unwrap();
        let env = canon(&t.0.join("dev/env-1"));
        assert_eq!(held(&nested), std::slice::from_ref(&env));
        assert_eq!(held(&env), std::slice::from_ref(&env));
        let run = canon(&t.0.join("run/r-1"));
        assert_eq!(held(&t.0.join("run/r-1")), [run]);
        // A build's scratch in an environment is marked: a run below it holds both.
        let build = env.join(".build-1-0-x");
        std::fs::create_dir_all(build.join("inner")).unwrap();
        std::fs::write(build.join(HOLD_LOCK), b"").unwrap();
        assert_eq!(held(&build.join("inner")), [build.clone(), env.clone()]);
        assert_eq!(held(&build), [build.clone(), env.clone()]);

        let own = t.0.join("own");
        let inner = own.join("svc-db/inner");
        std::fs::create_dir_all(&inner).unwrap();
        assert_eq!(held(&inner), [canon(&inner)]);
        // Only the hold lock marks a state dir.
        std::fs::write(own.join(ACTIVE_STAMP), b"").unwrap();
        assert_eq!(held(&inner), [canon(&inner)]);
        std::fs::write(own.join(HOLD_LOCK), b"").unwrap();
        assert_eq!(held(&inner), [canon(&own)]);
        assert_eq!(held(&own), [canon(&own)]);
        // The nearest marked one, nothing above it.
        std::fs::write(own.join("svc-db").join(HOLD_LOCK), b"").unwrap();
        assert_eq!(held(&inner), [canon(&own.join("svc-db"))]);
        // `$HOME` is never one, nor anything above it.
        assert_eq!(
            holding_state_dirs_in(&own.join("x"), &bases, Some(&canon(&own))),
            [canon(&own.join("x"))]
        );
        assert_eq!(
            holding_state_dirs_in(&inner, &bases, Some(&canon(&own))),
            [canon(&own.join("svc-db"))]
        );
    }

    /// A hold lock replaced by a link, or by anything this user cannot open, is never followed:
    /// runs and removals of its state dir are refused, naming the file to remove, and go on
    /// once it is removed.
    #[test]
    fn a_hold_lock_that_cannot_be_opened_names_itself() {
        use std::os::fd::AsFd;
        if crate::testutil::rerun_alone(
            "run::tests::a_hold_lock_that_cannot_be_opened_names_itself",
        ) {
            return;
        }
        let t = crate::testutil::scratch("hold-link");
        let env = t.0.join("env");
        std::fs::create_dir_all(&env).unwrap();
        let target = t.0.join("elsewhere");
        std::os::unix::fs::symlink(&target, env.join(HOLD_LOCK)).unwrap();
        let removal = || hold_for_removal(vk_fs::open_dir(&env).unwrap().as_fd(), &env);
        let run = || lock_state_dir_within(&env, vec![env.clone()], Duration::ZERO, || {});
        let path = env.join(HOLD_LOCK).display().to_string();
        for e in [removal().unwrap_err(), run().map(|_| ()).unwrap_err()] {
            let e = format!("{e:#}");
            assert!(e.contains(&path) && e.contains("remove it"), "{e}");
        }
        assert!(!target.exists(), "the link was followed");
        std::fs::remove_file(env.join(HOLD_LOCK)).unwrap();
        drop(run().unwrap());
        removal().unwrap();
    }

    /// The run of a state dir and runs below it hold their locks side by side; a removal of
    /// that dir is refused while any of them runs, and none starts while a removal holds it.
    #[test]
    fn runs_on_and_below_a_state_dir_coexist_and_exclude_its_removal() {
        use std::os::fd::AsFd;
        if crate::testutil::rerun_alone(
            "run::tests::runs_on_and_below_a_state_dir_coexist_and_exclude_its_removal",
        ) {
            return;
        }
        let t = crate::testutil::scratch("nested-run");
        let env = t.0.join("env");
        let nested = env.join("cache/vm");
        std::fs::create_dir_all(&nested).unwrap();
        let lock =
            |dir: &Path| lock_state_dir_within(dir, vec![env.clone()], Duration::ZERO, || {});
        let removal = || hold_for_removal(vk_fs::open_dir(&env).unwrap().as_fd(), &env);

        let primary = lock(&env).unwrap();
        let below = lock(&nested).unwrap();
        let other = env.join("cache/other");
        std::fs::create_dir_all(&other).unwrap();
        let second = lock(&other).unwrap();
        let refused = removal().unwrap_err().to_string();
        assert!(
            refused.contains("is in use by a VM run on it or below it"),
            "{refused}"
        );
        drop((primary, second));
        assert!(removal().is_err(), "a run below it alone keeps it");
        drop(below);
        let primary = lock(&env).unwrap();
        assert!(removal().is_err(), "its own run alone keeps it");
        drop(primary);

        let held = removal().expect("free once the runs end");
        for dir in [&env, &nested] {
            let refused = lock(dir).unwrap_err().to_string();
            assert!(refused.contains("is being removed or reset"), "{refused}");
        }
        drop(held);
        lock(&env).unwrap();
        lock(&nested).unwrap();
    }

    /// A state dir's removal holds its hold lock: refused while a run below holds it, the
    /// run's own lock converted, and the lock file unlinked with the rest.
    #[test]
    fn a_state_dir_goes_only_while_no_run_below_it_holds_it() {
        if crate::testutil::rerun_alone(
            "run::tests::a_state_dir_goes_only_while_no_run_below_it_holds_it",
        ) {
            return;
        }
        let t = crate::testutil::scratch("remove-held");
        let env = t.0.join("env");
        let nested = env.join("cache/vm");
        std::fs::create_dir_all(&nested).unwrap();
        let lock =
            |dir: &Path| lock_state_dir_within(dir, vec![env.clone()], Duration::ZERO, || {});
        let own = lock(&env).unwrap();
        let below = lock(&nested).unwrap();
        let e = remove_state_dir(&env, Some(&own)).unwrap_err();
        assert!(e.downcast_ref::<InUseBelow>().is_some(), "{e:#}");
        assert!(nested.exists());
        drop((own, below));

        let own = lock(&env).unwrap();
        let below = lock(&nested).unwrap();
        // Below it, the state dir's lock is taken.
        let e = remove_state_dir(&env.join("cache"), None).unwrap_err();
        assert!(e.downcast_ref::<InUseBelow>().is_some(), "{e:#}");
        drop(below);
        let e = remove_state_dir(&env.join("cache"), None).unwrap_err();
        assert!(
            e.downcast_ref::<InUseBelow>().is_some(),
            "its own run holds it too: {e:#}"
        );
        let done = remove_state_dir(&env, Some(&own)).unwrap();
        assert!(done.skipped.is_empty());
        assert!(!env.exists());
    }

    /// A temporary run dir with a run below it outlives its own run.
    #[test]
    fn a_temporary_dir_holding_a_run_below_it_is_kept() {
        if crate::testutil::rerun_alone(
            "run::tests::a_temporary_dir_holding_a_run_below_it_is_kept",
        ) {
            return;
        }
        let t = crate::testutil::scratch("tmp-held");
        let path = t.0.join("launch-1");
        let mut work = WorkDir::create(path.clone()).unwrap();
        work.lock().unwrap();
        let nested = path.join("inner");
        std::fs::create_dir_all(&nested).unwrap();
        let below =
            lock_state_dir_within(&nested, holding_state_dirs(&nested), Duration::ZERO, || {})
                .unwrap();
        drop(work);
        assert!(nested.exists());
        drop(below);
        let work = WorkDir::create(path.clone()).unwrap();
        drop(work);
        assert!(!path.exists());
    }

    /// A run that waited out a removal of the dir holding it does not start on what is left.
    #[test]
    fn a_run_that_waited_out_a_removal_does_not_start() {
        use std::os::fd::AsFd;
        let t = crate::testutil::scratch("removed-hold");
        let env = t.0.join("env");
        std::fs::create_dir_all(&env).unwrap();
        let mut held =
            Some(hold_for_removal(vk_fs::open_dir(&env).unwrap().as_fd(), &env).unwrap());
        let got = lock_state_dir_within(&env, vec![env.clone()], Duration::from_secs(60), || {
            if let Some(held) = held.take() {
                std::fs::remove_file(env.join(HOLD_LOCK)).unwrap();
                drop(held);
            }
        });
        let err = got.unwrap_err().to_string();
        assert!(err.contains("was removed or replaced"), "{err}");
    }

    #[test]
    fn a_locked_temporary_dir_reads_as_a_live_run() {
        let path = std::env::temp_dir().join(format!("vk-tmplock-{}", std::process::id()));
        let mut work = WorkDir::create(path.clone()).unwrap();
        work.lock().unwrap();
        // Idempotent: a second lock through another descriptor would refuse itself.
        work.lock().unwrap();
        assert!(lock_state_dir_within(&path, vec![], Duration::ZERO, || {}).is_err());

        drop(work);
        assert!(!path.exists());
    }

    #[test]
    fn a_relative_state_dir_is_pinned_absolute() {
        let dir = std::env::temp_dir().join(format!("vk-relstate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cwd = std::env::current_dir().unwrap();
        let up = PathBuf::from_iter(cwd.components().skip(1).map(|_| ".."));
        let relative = up.join(dir.strip_prefix("/").unwrap());
        let work = WorkDir::pinned(relative, None).unwrap();
        assert_eq!(work.path, std::path::absolute(&work.path).unwrap());
        assert!(work.path.is_absolute() && work.path.is_dir());
        drop(work);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The persistent data of a run with a state dir of its own is kept there; of one that
    /// shares the project's, beside the compose file, as without a state dir.
    #[test]
    fn a_run_on_the_projects_data_anchors_nothing_in_its_state_dir() {
        let work = Path::new("/state/run");
        let anchor = |state_dir: Option<&Path>, project_data| {
            let args = RunArgs {
                state_dir: state_dir.map(Path::to_path_buf),
                project_data,
                ..RunArgs::default()
            };
            compose_builtins(&args, work).unwrap().persist_anchor
        };
        assert_eq!(anchor(None, false), None);
        assert_eq!(anchor(Some(work), false).as_deref(), Some(work));
        assert_eq!(anchor(Some(work), true), None);
    }

    /// A pinned run records startup. Dropping its work directory clears the record even if
    /// the run never registered.
    #[test]
    fn a_pinned_run_is_starting_until_up_or_gone() {
        let t = crate::testutil::scratch("starting");
        let starting = |dir: &Path| crate::vmstate::read(dir).map(|r| r.state);
        let work = WorkDir::pinned(t.0.clone(), None).unwrap();
        assert_eq!(starting(&t.0), None);
        work.say_starting();
        assert_eq!(starting(&t.0), Some(crate::vmstate::State::Starting));
        drop(work);
        assert_eq!(starting(&t.0), None, "the run is over");
    }

    /// A remembered run's lock is on the dir `main` named: gone since, it is not made again
    /// for the run to boot in a dir no lock covers.
    #[test]
    fn a_held_lock_never_has_its_dir_made_again() {
        let dir = std::env::temp_dir().join(format!("vk-heldstate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let held = std::fs::File::open(&dir).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        assert!(WorkDir::pinned(dir.clone(), Some(held.into())).is_err());
        assert!(!dir.exists());
    }

    #[test]
    fn a_state_dir_held_for_an_instant_is_not_in_use() {
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("vk-statelock-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Model `vms::alive` holding the lock through a separate descriptor until the
        // launcher's first attempt is refused.
        let probe = vk_fs::LockFile::new(std::fs::File::open(&dir).unwrap());
        // SAFETY: flock(2) on an fd owned by `probe`, which outlives the call.
        assert_eq!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let mut probe = Some(probe);
        let held =
            lock_state_dir_within(&dir, vec![], Duration::from_secs(60), || drop(probe.take()));
        assert!(
            held.is_ok(),
            "a probe must not read as a live run: {:#}",
            held.unwrap_err()
        );
        assert!(probe.is_none(), "the probe's lock was never refused");

        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_state_dir_names_the_run_holding_it() {
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("vk-statelock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // A second descriptor on the same directory, so the holder can be looked up the
        // way the refusal path does — through the fd it already failed to lock.
        let probe = std::fs::File::open(&dir).unwrap();
        assert!(
            flock_holder(&probe).is_none(),
            "an unlocked dir has no holder"
        );
        // The kernel keeps a lock list per CPU, so pin this thread (libtest gives each test
        // its own) for the holder and the fillers below to land on the same one, in order.
        // SAFETY: an all-zero cpu_set_t is the empty set; sched_getcpu takes no arguments;
        // sched_setaffinity reads a mask owned here.
        unsafe {
            let cpu = usize::try_from(libc::sched_getcpu()).unwrap();
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            assert_eq!(
                libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set),
                0
            );
        }
        let held = lock_state_dir(&dir).unwrap();

        // flock keys on the open file description, so a second acquisition through a
        // fresh fd is refused even from the process already holding it — which is what
        // makes this testable without spawning a second vk.
        let refusal = lock_state_dir(&dir).unwrap_err().to_string();
        assert!(
            refusal.contains(&dir.display().to_string())
                && refusal.contains("pass a different --state-dir"),
            "the refusal must name the dir and the way out: {refusal}"
        );
        // Naming the holder is best-effort: `/proc/locks` keys on the superblock device,
        // which a btrfs subvolume's `st_dev` does not match, so a `TMPDIR` there resolves
        // nobody. Where procfs does name one, it has to be this process. Matched on the
        // pid alone — the age is recomputed per lookup, so a run straddling a second
        // boundary between the two renders two different strings.
        let pid = format!("pid {}", std::process::id());
        // Enough other locks that the listing outgrows one page, which one read(2) of the
        // seq_file can stop at: a holder listed past it must still be found. At some 60 bytes
        // a line, one per 32 bytes of page is well past a page on their own. They are taken
        // after the holder because the kernel lists newer locks first (hlist_add_head on the
        // per-CPU file_lock_list), which puts the holder behind them on the CPU pinned above.
        // SAFETY: sysconf(3) has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let filler: Vec<std::fs::File> = (0..page / 32)
            .map(|i| {
                let f = std::fs::File::create(dir.join(format!("filler-{i}"))).unwrap();
                // SAFETY: flock(2) on an fd owned by `f`, which outlives the call.
                assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
                f
            })
            .collect();
        // Skip only if the device is absent from the listing. A visible filler on the
        // same filesystem means a missing holder is a lookup failure.
        let covered = holder_pid(
            &proc_locks().unwrap(),
            &proc_locks_key(filler.last().unwrap()).unwrap(),
        )
        .is_some();
        match flock_holder(&probe) {
            Some(who) => {
                assert!(
                    who.starts_with(&pid),
                    "expected this process as the holder, got {who}"
                );
                assert!(
                    refusal.contains(&pid),
                    "the refusal must name the holder: {refusal}"
                );
            }
            None if covered => panic!(
                "/proc/locks lists the fillers in {} but not their holder",
                dir.display()
            ),
            None => eprintln!("skipped: /proc/locks names no holder for {}", dir.display()),
        }

        drop(filler);
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A non-root caller can lock a mode 0400 disk even though it cannot open it for writing.
    #[test]
    fn a_disk_is_locked_whatever_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        if crate::testutil::rerun_alone("run::tests::a_disk_is_locked_whatever_its_mode") {
            return;
        }
        let t = crate::testutil::scratch("lock-exclusive");
        let disk = t.0.join("d.qcow2");
        std::fs::write(&disk, "").unwrap();
        for mode in [0o600, 0o400] {
            std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(mode)).unwrap();
            let held = lock_exclusive(&disk, |_| anyhow!("busy")).unwrap();
            let err = lock_exclusive(&disk, |_| anyhow!("busy")).unwrap_err();
            assert_eq!(err.to_string(), "busy", "{mode:o}");
            drop(held);
        }
    }

    #[test]
    fn a_filesystem_without_locks_is_told_from_a_lock_held() {
        for errno in [libc::EWOULDBLOCK, libc::EACCES] {
            assert_eq!(unlocked_by(Some(errno), true), Unlocked::Busy, "{errno}");
        }
        for errno in [libc::ENOLCK, libc::EOPNOTSUPP, libc::ENOSYS] {
            assert_eq!(unlocked_by(Some(errno), true), Unlocked::CannotLock);
        }
        assert_eq!(unlocked_by(Some(libc::EBADF), false), Unlocked::CannotLock);
        assert_eq!(unlocked_by(Some(libc::EBADF), true), Unlocked::Failed);
        assert!(is_smb(0xFE53_4D42) && is_smb(0xFFFF_FFFF_FF53_4D42));
        assert!(!is_smb(0x6969), "NFS");
    }

    #[test]
    fn reads_the_flock_holder_out_of_proc_locks() {
        let want = "fc:01:22151305";
        let locks = "\
1: POSIX  ADVISORY  WRITE 1111 fc:01:22151305 0 EOF
2: FLOCK  ADVISORY  WRITE 2222 fc:01:22151305 0 EOF
2: -> FLOCK  ADVISORY  WRITE 3333 fc:01:22151305 0 EOF
3: FLOCK  ADVISORY  WRITE 4444 fc:01:99999999 0 EOF
";
        // The FLOCK holder, not the POSIX lock on the same inode, not a lock on another
        // inode, and not the request blocked behind the holder.
        assert_eq!(holder_pid(locks, want), Some(2222));
        assert_eq!(holder_pid(locks, "00:00:1"), None);
        // A request blocked behind a holder is never the holder, whatever its position in
        // the file: the `->` the kernel prefixes it with lands where this shape wants
        // `FLOCK`. Asserted on its own, since above it is also outranked by line order.
        assert_eq!(
            holder_pid(
                "2: -> FLOCK  ADVISORY  WRITE 3333 fc:01:22151305 0 EOF\n",
                want
            ),
            None
        );
        // A lock held over NFS, or by an owner outside this pid namespace, names no
        // process this host can be pointed at.
        for line in [
            "5: FLOCK  ADVISORY  WRITE -1 fc:01:22151305 0 EOF\n",
            "5: FLOCK  ADVISORY  WRITE 0 fc:01:22151305 0 EOF\n",
        ] {
            assert_eq!(holder_pid(line, want), None, "{line}");
        }
        // A truncated line yields nothing rather than a wrong pid.
        assert_eq!(holder_pid("6: FLOCK  ADVISORY\n", want), None);
    }

    #[test]
    fn reads_the_flocks_a_descriptor_holds_out_of_its_fdinfo() {
        let want = "fc:01:22151305";
        let info = "\
pos:\t0
flags:\t02100000
mnt_id:\t36
ino:\t22151305
lock:\t1: FLOCK  ADVISORY  WRITE 2512596 fc:01:22151305 0 EOF
";
        assert!(fdinfo_holds(info, want));
        assert!(!fdinfo_holds(info, "fc:01:99999999"));
        // A POSIX lock on the same inode is not the state dir's flock.
        assert!(!fdinfo_holds(
            "lock:\t1: POSIX  ADVISORY  WRITE 2512596 fc:01:22151305 0 EOF\n",
            want
        ));
        assert!(!fdinfo_holds("pos:\t0\nino:\t22151305\n", want));
    }

    /// After the original process exits, only processes that kept the open file
    /// description still hold the lock, as in a `--detach` run.
    #[test]
    fn a_lock_inherited_from_an_exited_taker_is_held_by_its_heir() {
        let dir = crate::testutil::scratch("inherited-lock");
        let f = std::fs::File::open(&dir.0).unwrap();
        let taker = crate::testutil::lock_from_exited_child(&f);
        let Some(named) = flock_holder_pid(&f) else {
            // See `a_refused_state_dir_names_the_run_holding_it`: a btrfs `TMPDIR`.
            eprintln!(
                "skipped: /proc/locks names no holder for {}",
                dir.0.display()
            );
            return;
        };
        assert_eq!(
            named, taker,
            "/proc/locks names the process that took the lock"
        );
        let me = i32::try_from(std::process::id()).unwrap();
        assert_eq!(flock_held_by(&f, me), Some(true));
        let other = crate::testutil::StandIn::spawn();
        assert_eq!(
            flock_held_by(&f, i32::try_from(other.id()).unwrap()),
            Some(false)
        );
    }

    #[test]
    fn every_build_stage_guest_is_told_it_is_one_and_to_keep_its_memory_mark() {
        // Pin both gates in every build-guest cmdline shape.
        for cmdline in [
            build_guest_cmdline(None, false),
            build_guest_cmdline(Some("vdb"), false),
            build_guest_cmdline(Some("vdb"), true),
        ] {
            for token in ["VIRTKIT_BUILD=1", "VIRTKIT_MEMMARK=1"] {
                assert!(cmdline.split_whitespace().any(|t| t == token), "{cmdline}");
            }
        }
        let plain = build_guest_cmdline(None, false);
        assert!(!plain.contains("VIRTKIT_TMP_DEV") && !plain.contains("VIRTKIT_KERNEL"));
        assert!(build_guest_cmdline(Some("vdb"), true).contains(" VIRTKIT_TMP_DEV=/dev/vdb"));
        assert!(build_guest_cmdline(None, true).contains(" VIRTKIT_KERNEL=image"));
    }
}
