//! The docker-compose subset `vk run --compose` consumes — the service
//! declaration, kept isomorphic to compose so a compose file (or a GitLab CI
//! `services:` block, which is a subset of it) migrates mechanically.
//!
//! Top level: `services:`, `volumes:` (named volumes, each a disk vk keeps) and `secrets:`.
//! Supported per service: `image` xor `build.{context, dockerfile (string or list —
//! a vk extension merging the files into one stage namespace), target, args,
//! additional_contexts (directories only)}`,
//! `environment` (with `env_file` read under it), `command`, `entrypoint`, `user`,
//! `hostname`, `depends_on` (start order, health or successful completion), `healthcheck`,
//! `secrets`, `x-virtkit`, `volumes` and `profiles`. Volumes are binds (`,optional` skips
//! an absent source) or named volumes declared under top-level `volumes:`. A profiled
//! service starts only when activated or required by another service.
//! **Unknown keys are errors.** Ignoring one could silently change behavior.
//!
//! ```yaml
//! services:
//!   redis:
//!     image: redis:7-alpine       # pulled; fingerprint = manifest digest
//!   db:
//!     build: ./db                 # shorthand: context ./db, ./db/Dockerfile
//!   app:
//!     build:
//!       context: .                # shared by all the service's dockerfiles
//!       dockerfile: [base.Dockerfile, app.Dockerfile]  # merged stage namespace
//!       target: app               # any stage across the merged files
//!       additional_contexts:      # extra dirs, read via COPY --from=<name>
//!         shared: ../shared       #   (also the `- shared=../shared` list form)
//!     depends_on: [db, redis]
//! ```
//!
//! Values interpolate `$VAR`, `${VAR}` and `${VAR:-default}` from the environment over a
//! sibling `.env` ([`load`]). Local runs also supply reserved `${VK_*}` values
//! ([`Builtins`]), keeping host paths and ids out of committed files.
//!
//! Runtime config follows the compose model: the image (its config sidecar / OCI
//! config) carries the defaults, the service entries are start-time overrides —
//! merged by [`merged_config`] and handed to the guest at boot. Changing an
//! override never rebuilds an image.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use vk_core::runcfg::RunConfig;

/// A Windows bundle's machine description: the file that makes a directory an `image:` names
/// a bundle, which `uefi` boots.
pub const MANIFEST: &str = "vm.json";

/// Where a Windows service reads its compose secrets, as Docker puts them on Windows.
pub const SECRETS_DIR: &str = r"C:\ProgramData\Docker\secrets";

/// One declared service, mapped from a compose `services.<name>` entry.
#[derive(Debug, Clone)]
pub struct Unit {
    pub name: String,
    /// guest hostname (compose `hostname`, default: the service name)
    pub hostname: String,
    pub source: Source,
    /// Start-time overrides layered over the image's runtime config. Contains only
    /// `environment:` entries until [`resolve_env_files`] adds `env_files` beneath them.
    pub environment: Vec<(String, String)>,
    /// Compose `env_file` entries in declaration order as (anchored path, required).
    /// [`resolve_env_files`] reads them after untrusted callers have vetted the paths.
    pub env_files: Vec<(PathBuf, bool)>,
    pub entrypoint: Option<Vec<String>>,
    /// `None` for a [`Source::Bundle`], which carries its command line itself.
    pub command: Option<Vec<String>>,
    pub user: Option<String>,
    /// services that must start before this one; [`Self::wait_for`] adds their conditions
    /// beyond start ordering
    pub depends_on: Vec<String>,
    pub volumes: Vec<Volume>,
    /// compose profiles: a service with any profile assigned is declared but NOT
    /// started at start-up unless one of its profiles is activated (`--profile`)
    /// or an enabled service depends on it — `virtctl start` works regardless
    pub profiles: Vec<String>,
    /// Who runs as PID 1 in this unit's guest (compose `x-virtkit.init`), applied
    /// identically whether the unit boots as the primary (`--primary`) or a sibling.
    /// `Default` = vk-agent; `Image` = the image's own `/sbin/init`; `Entrypoint` =
    /// the image's own ENTRYPOINT+CMD.
    pub init: crate::fullvm::InitSource,
    /// Which kernel this unit's guest boots on (compose `x-virtkit.kernel`), applied
    /// identically primary or sibling. `Default` = the pinned kernel; `Image` = a kernel in
    /// the service image or the image `from` names (its default, or the file `path` names) +
    /// that release's modules from the same image; `Path` = an explicit kernel file.
    pub kernel: crate::fullvm::KernelSource,
    /// `x-virtkit.kernel_args` entries split on whitespace and validated by
    /// [`crate::fullvm::kernel_args`]. They follow vk's arguments for both primary and
    /// sibling VMs. An empty list adds none.
    pub kernel_args: Vec<String>,
    /// This unit's guest vCPU count (compose `x-virtkit.cpus`), applied identically
    /// primary or sibling; `None` = the consumer's default.
    pub cpus: Option<u32>,
    /// This unit's guest RAM (compose `x-virtkit.mem`, `<n>G`/`<n>M`/MiB), applied
    /// identically primary or sibling; `None` = the consumer's default.
    pub mem: Option<String>,
    /// How this unit's guest trims idle file cache (compose `x-virtkit.reclaim`); `None` =
    /// the consumer's default (`--reclaim`, `[executor.vm] reclaim`, else none, which trims
    /// as `auto` does but sizes no bundle's balloon).
    pub reclaim: Option<vk_core::reclaim::Policy>,
    /// The DAX window this unit's virtio-fs shares get (compose `x-virtkit.dax`); `None` =
    /// the consumer's default (`--dax`, `[executor.vm] dax`, else the default window).
    pub dax: Option<crate::vmm::Dax>,
    /// Whether this unit's guest runs microVMs of its own (compose `x-virtkit.nested`),
    /// applied identically primary or sibling — a service that is itself a hypervisor
    /// (a vk builder, a nested test runner). `false` = no nesting, the default.
    pub nested: bool,
    /// Host USB devices this unit's guest takes over (compose `x-virtkit.usb`), as written:
    /// `VID:PID`, a port path or `BUS/ADDR` each, resolved when the guest boots. Applied
    /// identically primary or sibling.
    pub usb: Vec<String>,
    /// How many NICs this unit's guest gets on the run LAN (compose `x-virtkit.nics`),
    /// applied identically primary or sibling. `1` (the default) is eth0 alone; more adds
    /// eth1 upward, each with its own address on the same segment — what an appliance that
    /// segregates services across interfaces needs.
    pub nics: u32,
    /// Whether, and where, this unit's `/` persists across restart and down/up (compose
    /// `x-virtkit.persist_root`), applied identically primary or sibling. `None` (the default)
    /// is today's throwaway CoW over the image, fresh every start. `Some` makes the root a
    /// standalone qcow2 at `roots/<service>.qcow2` under the run's state directory or the
    /// compose file's `.virtkit/` directory. The disk is created from the image on first use and
    /// re-materialized when the image changes: the whole-disk counterpart of an
    /// `overlay,persist` volume, for a stateful appliance whose state is not confined to a few
    /// directories. [`map_service`] sets the disk path. For CI jobs, [`Unit::keep_root_in`]
    /// changes the path to point inside the job's directory.
    pub persist_root_backing: Option<PathBuf>,
    /// `x-virtkit.smbios` applies to both the primary VM and sibling services.
    /// By default (`None`), vk requests no SMBIOS tables.
    pub smbios: Option<Smbios>,
    /// Compose display override (`x-virtkit.display`). `None` inherits the bundle's
    /// `vm.json` setting and `Some(None)` disables the display.
    pub display: Option<Option<crate::display::Display>>,
    /// Absolute ISO paths from `x-virtkit.cdroms`. `None` inherits the list in `vm.json`.
    pub cdroms: Option<Vec<PathBuf>>,
    /// `x-virtkit.boot` overrides the bundle's boot device. `None` keeps the bundle setting
    /// unless `cdroms: []` removes the drives and selects disk boot.
    pub boot: Option<crate::vmm::Boot>,
    /// eth0 on a host tap (compose `x-virtkit.tap`), applied identically primary or sibling:
    /// the guest holds an address on the tap's LAN, its switch ports follow as eth1 upward
    /// and the run's service names are pinned in its `/etc/hosts` (not in a `FROM iso:`
    /// machine's). `None` = switch only.
    pub tap: Option<crate::net::TapNet>,
    /// What `init: image` hands PID 1 to (compose `x-virtkit.init_argv`), applied identically
    /// primary or sibling; empty = the image's `/sbin/init`. Rides the boot config.
    pub handoff: vk_core::runcfg::Handoff,
    /// `x-virtkit.login_env` selects variables to restore at login for primaries and siblings
    /// alike. `None` uses the default for this unit's `init`.
    pub login_env: Option<vk_core::runcfg::LoginEnv>,
    /// How `/` is mounted when `init: image` hands PID 1 over (compose `x-virtkit.root`),
    /// applied identically primary or sibling.
    pub root: crate::fullvm::RootMode,
    /// The service's `secrets:`, resolved against the top-level declarations. A microVM
    /// reads each at `/run/secrets/<target>` through a read-only single-file bind in
    /// [`Self::volumes`]. A bundle's guest gets a copy before its provisioning runs: at
    /// `/run/secrets/<target>` for root only in a `FROM iso:` system, at
    /// `C:\ProgramData\Docker\secrets\<target>` for SYSTEM and administrators only in Windows.
    pub secrets: Vec<Secret>,
    /// How to tell the service is healthy (compose `healthcheck`), for a service that waits
    /// on it with `depends_on: {condition: service_healthy}`.
    pub healthcheck: Option<HealthCheck>,
    /// The dependencies this service waits on beyond their start (`depends_on` conditions
    /// `service_healthy` and `service_completed_successfully`).
    pub wait_for: Vec<(String, Condition)>,
}

impl Unit {
    /// Store the persistent root and its SMBIOS UUID file under `anchor` instead of
    /// beside the compose file.
    pub fn keep_root_in(&mut self, anchor: &Path) {
        if let Some(backing) = &mut self.persist_root_backing {
            *backing = persist_root_path(anchor, &self.name);
            if let Some(smbios) = &mut self.smbios {
                smbios.uuid_file = Some(uuid_path(backing));
            }
        }
    }
}

/// The identity in a guest's SMBIOS tables (compose `x-virtkit.smbios`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Smbios {
    /// The system UUID in RFC 4122 byte order. `None` requests a random UUID.
    pub uuid: Option<[u8; 16]>,
    /// The system serial number. `None` = the UUID as text ([`uuid_text`]).
    pub serial: Option<String>,
    /// [`map_service`] puts the file for a generated UUID beside the persistent root.
    /// [`Unit::keep_root_in`] moves both paths together. Without a file, each start
    /// generates a new UUID unless `uuid` is set.
    pub uuid_file: Option<PathBuf>,
}

/// `uuid` (RFC 4122 byte order) as text: `00112233-4455-6677-8899-aabbccddeeff`.
pub fn uuid_text(uuid: &[u8; 16]) -> String {
    let mut text = String::with_capacity(36);
    for (i, byte) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Accept the format [`uuid_text`] writes, in either case. Reject UUIDs with all bits
/// set or all bits clear because SMBIOS uses both values to indicate a missing UUID.
fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let digits = text.replace('-', "");
    if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let uuid = u128::from_str_radix(&digits, 16).ok()?.to_be_bytes();
    let spelled = uuid_text(&uuid) == text.to_ascii_lowercase();
    (spelled && uuid != [0; 16] && uuid != [0xff; 16]).then_some(uuid)
}

/// A compose `healthcheck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub test: HealthTest,
    pub interval: Duration,
    pub timeout: Duration,
    /// Failures in a row past `start_period` that make the service unhealthy (at least 1).
    pub retries: u32,
    /// How long failures do not count, from when a dependent starts waiting (Docker counts
    /// from the container's start).
    pub start_period: Duration,
}

/// A healthcheck's test: a program and its arguments, or a shell command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthTest {
    Exec(Vec<String>),
    Shell(String),
}

/// What a service waits for in a dependency before it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// Its healthcheck passes.
    Healthy,
    /// It ran to completion and ended successfully.
    CompletedSuccessfully,
}

/// A secret a service is given: the host file behind it and the name the guest reads it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub target: String,
    pub file: PathBuf,
}

/// Where a unit's image comes from.
#[derive(Debug, Clone)]
pub enum Source {
    /// pulled from a registry (fingerprint: the manifest digest)
    Image(String),
    /// built in-process from Dockerfile stage(s) (fingerprint: the stage key)
    Build {
        /// the service's Dockerfile(s); several merge into one stage namespace
        dockerfiles: Vec<PathBuf>,
        /// the build context, shared by all the service's files (compose semantics)
        context: PathBuf,
        /// `build.additional_contexts`: extra named contexts this service's stages may read
        /// with `COPY --from=<name>`, each already resolved against the compose file's dir.
        build_contexts: Vec<(String, PathBuf)>,
        target: Option<String>,
        args: Vec<(String, String)>,
    },
    /// `image:` points to a UEFI or BIOS bundle (`vm.json` and disks) booted by `bundle::service`.
    /// `vk build` creates these bundles from `FROM winiso:` or `FROM iso:` Dockerfiles.
    Bundle {
        dir: PathBuf,
        /// The compose `command:` overrides image provisioning. Keep strings intact until
        /// the OS is known ([`Cmd::windows_line`], [`Cmd::into_argv`]).
        command: Option<Cmd>,
        /// `dir` is the service's snapshot (`vk run --compose --from-snapshot`), which resumes
        /// provisioned already
        snapshot: bool,
        /// `x-virtkit.persistent` reuses the disks, UEFI variables and identity without
        /// provisioning. Other bundle services provision a fresh machine on each boot
        /// or resume an already provisioned snapshot.
        machine: bool,
    },
}

impl Source {
    /// Whether this bundle service keeps the same VM across starts (`x-virtkit.persistent`).
    pub fn is_machine(&self) -> bool {
        matches!(self, Source::Bundle { machine: true, .. })
    }
}

/// A bind mount
/// (`host:guest[:(ro|rw|overlay[,persist]|socket)[,optional]|:disk[,size=SIZE]]`), or a named
/// volume (`name:guest[:rw]`), which is a `disk` whose backing file vk keeps.
#[derive(Debug, Clone)]
pub struct Volume {
    pub host: PathBuf,
    pub guest: String,
    pub read_only: bool,
    /// Mount the share as the read-only lower layer of a tmpfs-backed overlayfs at `guest`,
    /// instead of mounting it directly: the guest reads the host tree but every write lands in
    /// guest RAM and never crosses back. Implies `read_only` for the share itself. Directory
    /// binds only (a single-file bind has nothing to overlay). With `persist` (below) the upper
    /// layer moves off tmpfs onto a host-backed ext4 disk, so writes survive across boots.
    pub overlay: bool,
    /// `overlay,persist`: back the overlay's writable upper layer with a persistent qcow2 disk
    /// (an ext4 formatted on first use, sized by `size=`) instead of a per-boot tmpfs, so
    /// overlay writes survive reboot, restart and down/up — the disk-based counterpart of the
    /// default RAM overlay. The backing file is auto-managed at [`Volume::persist_backing`]. The
    /// upper is reset (discarding its writes) when the service's base image or the overlay's
    /// lower tree changes, since a stale upper's whiteouts and copy-ups no longer match the
    /// layer beneath. Requires `overlay`.
    pub persist: bool,
    /// The host path is a regular file (not a directory): a single-file bind. Virtio-fs shares
    /// a directory, so this is served by a single-file fs (root = just this file) and linked
    /// into place in the guest, rather than mounted at `guest` directly.
    pub is_file: bool,
    /// The host path is a whole ext4 filesystem in a file, attached as a raw virtio-blk device
    /// and mounted at `guest` — not virtiofs-shared at all. Gives the guest full POSIX
    /// semantics (arbitrary chown, mknod, sockets) that a virtiofs share's host-side ownership
    /// mapping does not allow, and — unlike `overlay` — real persistence: the file, not a
    /// tmpfs layer, so its content survives across boots. Created and formatted on first use
    /// (the file does not exist yet); an existing file is trusted as-is, whatever a previous
    /// boot left in it. Mutually exclusive with `overlay`/`is_file`.
    pub disk: bool,
    /// Forward the host unix socket rather than sharing it. The guest listens at `guest` and
    /// relays each connection over vsock to `host`; only bytes cross. Explicit `:socket` and
    /// an automatically detected socket source are equivalent. Excludes every other mode.
    pub socket: bool,
    /// `ro,immutable` / `overlay,immutable`: the host does not change the tree while the VM
    /// runs, so the guest keeps every entry, attribute, miss and directory listing it fetched for the VM's life
    /// instead of asking the host again every few seconds — a tree-wide pass (`git status`, a
    /// build's dependency check) round-trips to the host once, not once per pass. Read-only
    /// modes only: the guest could not see a host-side change until it reboots.
    pub immutable: bool,
    /// Formatted capacity for a freshly created `disk` volume or `overlay,persist` upper, from
    /// its `size=` suffix. Ignored once the backing file already exists — its own capacity
    /// applies, since this ext4 writer has no resize. `None` uses a generous built-in default.
    pub disk_size_mib: Option<u64>,
    /// Host backing file for an `overlay,persist` upper layer, auto-managed under the compose
    /// file's `.virtkit/overlays/` directory and keyed by service + guest path. `None` on a
    /// plain (tmpfs) overlay and on every non-overlay volume; filled in by [`map_service`],
    /// which alone knows the owning service's name. See [`ensure_persist_overlay_backing`].
    pub persist_backing: Option<PathBuf>,
    /// Project or host volume backed by `host`. `None` for a bind. Without a data directory,
    /// a host volume has an empty `host` and [`check_named_volumes`] rejects its use.
    pub named: Option<NamedVolume>,
}

/// A named volume a service mounts, as the compose file's top-level `volumes:` declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVolume {
    /// Name used for the backing file.
    pub name: String,
    /// Shared across projects on this host (`name:` or `external: true`).
    pub shared: bool,
    /// `external: true` requires an existing volume. Boot fails if it is missing.
    pub external: bool,
}

impl NamedVolume {
    /// A project volume and a host volume can have the same name.
    fn key(&self) -> (bool, &str) {
        (self.shared, &self.name)
    }

    /// Require a nonempty backing path. For external volumes, the path must exist.
    fn check_available(&self, host: &Path) -> Result<()> {
        let name = &self.name;
        if host.as_os_str().is_empty() {
            bail!(
                "volume {name:?}: a host-wide volume (`name:` or `external`) is kept in vk's data \
                 directory, which this run has none of"
            );
        }
        if self.external && !host.exists() {
            bail!(
                "external volume {name:?} does not exist ({}): the first run to mount it from a \
                 compose file declaring it with `name: {name}` and no `external` creates it",
                host.display()
            );
        }
        Ok(())
    }
}

impl Volume {
    /// The cache policy for this volume's share.
    pub fn cache(&self) -> crate::vmm::ShareCache {
        if self.immutable {
            crate::vmm::ShareCache::Immutable
        } else {
            crate::vmm::ShareCache::Auto
        }
    }

    /// Whether the guest gets this volume over virtio-fs: every mode but `disk` and `socket`.
    pub fn is_virtiofs(&self) -> bool {
        !self.disk && !self.socket
    }
}

/// The service's start-time config layered over the image's defaults, compose
/// semantics: environment upserts; `entrypoint:` replaces the entrypoint AND drops
/// the image's cmd (`command:`, when also given, replaces it); `command:` alone
/// replaces only the cmd; `user:` replaces the user. The image keeps its workdir.
pub fn merged_config(image: &RunConfig, unit: &Unit) -> RunConfig {
    let mut env = image.env.clone();
    for (k, v) in &unit.environment {
        match env.iter_mut().find(|(ek, _)| ek == k) {
            Some(e) => e.1 = v.clone(),
            None => env.push((k.clone(), v.clone())),
        }
    }
    let (entrypoint, cmd) = match (&unit.entrypoint, &unit.command) {
        (Some(e), Some(c)) => (e.clone(), c.clone()),
        (Some(e), None) => (e.clone(), Vec::new()),
        (None, Some(c)) => (image.entrypoint.clone(), c.clone()),
        (None, None) => (image.entrypoint.clone(), image.cmd.clone()),
    };
    RunConfig {
        env,
        user: unit.user.clone().unwrap_or_else(|| image.user.clone()),
        workdir: image.workdir.clone(),
        entrypoint,
        cmd,
        // The readiness port gate is an image property; compose overrides never change it.
        exposed_ports: image.exposed_ports.clone(),
        handoff: unit.handoff.clone(),
        login_env: unit.login_env.clone(),
    }
}

/// Start order over the units: dependencies first (DFS), unknown names and cycles
/// are errors. Returns indices into `units`.
pub fn boot_order(units: &[Unit]) -> Result<Vec<usize>> {
    let by_name: BTreeMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.name.as_str(), i))
        .collect();
    let mut order = Vec::new();
    let mut state = vec![0u8; units.len()]; // 0 unvisited, 1 visiting, 2 done
    fn visit(
        i: usize,
        units: &[Unit],
        by_name: &BTreeMap<&str, usize>,
        state: &mut [u8],
        order: &mut Vec<usize>,
    ) -> Result<()> {
        match state[i] {
            2 => return Ok(()),
            1 => bail!("depends_on cycle through service {:?}", units[i].name),
            _ => {}
        }
        state[i] = 1;
        for dep in &units[i].depends_on {
            let &d = by_name.get(dep.as_str()).with_context(|| {
                format!("service {:?} depends_on unknown {dep:?}", units[i].name)
            })?;
            visit(d, units, by_name, state, order)?;
        }
        state[i] = 2;
        order.push(i);
        Ok(())
    }
    for i in 0..units.len() {
        visit(i, units, &by_name, &mut state, &mut order)?;
    }
    Ok(order)
}

/// Which units start eagerly, given the activated profiles — compose semantics:
/// a unit with no profiles always starts; a profiled unit starts when one of its
/// profiles is active, or when an enabled unit (transitively) depends on it. The
/// rest stay declared-but-down, for `virtctl start`.
pub fn enabled(units: &[Unit], active_profiles: &[String]) -> Vec<bool> {
    let by_name: BTreeMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.name.as_str(), i))
        .collect();
    let mut on = vec![false; units.len()];
    let mut stack: Vec<usize> = units
        .iter()
        .enumerate()
        .filter(|(_, u)| {
            u.profiles.is_empty() || u.profiles.iter().any(|p| active_profiles.contains(p))
        })
        .map(|(i, _)| i)
        .collect();
    while let Some(i) = stack.pop() {
        if std::mem::replace(&mut on[i], true) {
            continue;
        }
        for dep in &units[i].depends_on {
            // unknown deps are boot_order's error to report; skip here.
            if let Some(&d) = by_name.get(dep.as_str()) {
                stack.push(d);
            }
        }
    }
    on
}

/// The transitive `depends_on` closure of one unit, excluding the unit itself —
/// `docker compose run` semantics: running a service starts its dependencies
/// (profiled or not) and nothing else. Unknown names are `boot_order`'s error to
/// report; they are skipped here.
pub fn dependency_closure(units: &[Unit], root: usize) -> Vec<bool> {
    let by_name: BTreeMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.name.as_str(), i))
        .collect();
    let mut on = vec![false; units.len()];
    let mut stack = vec![root];
    while let Some(i) = stack.pop() {
        for dep in &units[i].depends_on {
            if let Some(&d) = by_name.get(dep.as_str())
                && !std::mem::replace(&mut on[d], true)
            {
                stack.push(d);
            }
        }
    }
    on[root] = false;
    on
}

/// Before building or booting the units selected by `on`, reject missing external volumes,
/// host volumes without a data directory and disks shared by two selected services.
/// Only one guest can mount a named volume at a time.
pub fn check_named_volumes(units: &[Unit], on: &[bool]) -> Result<()> {
    let mut mounted_by: BTreeMap<(bool, &str), &str> = BTreeMap::new();
    for (unit, _) in units.iter().zip(on).filter(|(_, on)| **on) {
        for vol in &unit.volumes {
            let Some(named) = &vol.named else { continue };
            named
                .check_available(&vol.host)
                .with_context(|| format!("service {}", unit.name))?;
            if let Some(other) = mounted_by.insert(named.key(), &unit.name)
                && other != unit.name
            {
                let name = &named.name;
                bail!(
                    "volume {name:?} is mounted by both services {other} and {}: a named volume \
                     is one guest's at a time",
                    unit.name
                );
            }
        }
    }
    Ok(())
}

/// Reserved `${VK_*}` interpolation values for a local run.
///
/// They expose the workspace, state directory, running `vk`, and effective uid/gid without
/// a generated `.env`. The GitLab executor passes `None` for untrusted job-authored compose
/// files, making every `${VK_*}` reference an error.
#[derive(Debug, Clone)]
pub struct Builtins {
    /// `${VK_WORKSPACE}` — the run's workspace root (`--workspace`, else the launch cwd)
    pub workspace: PathBuf,
    /// `${VK_STATE_DIR}` — the run's state directory (`--state-dir`, else per-pid launch
    /// scratch removed when the run ends). `None` for `vk build --compose` without
    /// `--state-dir`; referencing it then fails instead of inventing a directory.
    pub state_dir: Option<PathBuf>,
    /// `${VK_SELF}` — the running `vk`, for the bind that hands a guest its own copy
    pub vk_self: PathBuf,
    /// `${VK_UID}` — the effective host uid, for a build arg that keeps a shared tree's
    /// ownership coherent
    pub uid: u32,
    /// `${VK_GID}` — the effective host gid, as `uid`
    pub gid: u32,
    /// Base for `persist_root` roots, `overlay,persist` uppers and project volumes.
    /// A run's own durable state directory (`vk dev`, `--state-dir` or `--name`) keeps these
    /// outside the workspace and the guest's view. Otherwise `None` puts them under `.virtkit/`
    /// beside the compose file, where the project's next run finds them.
    /// The caller sets this separately from [`Self::resolve`]. It has no `${VK_*}` name.
    pub persist_anchor: Option<PathBuf>,
    /// Host volumes (`name:` or `external: true`) live under `$XDG_DATA_HOME/virtkit/volumes`
    /// or `~/.local/share/virtkit/volumes`. `None` if neither base path is absolute.
    /// This field has no `${VK_*}` name.
    pub volumes: Option<PathBuf>,
}

/// Every name [`Builtins`] answers. References reserve the entire `VK_` prefix so typos do
/// not fall through to the environment. Definitions reserve only these five names, and only
/// when builtins are supplied (see [`load_with_env`]).
const BUILTIN_NAMES: [&str; 5] = [
    "VK_WORKSPACE",
    "VK_STATE_DIR",
    "VK_SELF",
    "VK_UID",
    "VK_GID",
];

impl Builtins {
    /// Resolve the builtins for this process: `workspace` (or the cwd) and `state_dir` as
    /// absolute paths, the running executable, and the effective uid/gid.
    pub fn resolve(workspace: Option<&Path>, state_dir: Option<&Path>) -> Result<Self> {
        let workspace = match workspace {
            // Check before `parse_volume` treats a missing source as a directory share and
            // turns a flag typo into a later mount error.
            Some(w) if !w.is_dir() => bail!("--workspace {} is not a directory", w.display()),
            Some(w) => absolute(w)?,
            None => std::env::current_dir().context("resolving the workspace (the cwd)")?,
        };
        Ok(Self {
            workspace,
            state_dir: state_dir.map(absolute).transpose()?,
            vk_self: std::env::current_exe().context("resolving this vk executable")?,
            // SAFETY: geteuid/getegid always succeed and touch no memory.
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            // The caller sets this only when the state dir is durable; see the field doc.
            persist_anchor: None,
            volumes: host_volumes_dir(),
        })
    }

    /// The value of one reserved name. An unknown `VK_` name is an error naming the
    /// supported set — the prefix never falls back to the environment.
    fn value(&self, name: &str) -> Result<String> {
        match name {
            "VK_WORKSPACE" => path_value(name, &self.workspace),
            "VK_STATE_DIR" => match &self.state_dir {
                Some(dir) => path_value(name, dir),
                None => bail!(
                    "compose references ${{{name}}}, but this command has no run state dir — \
                     pass `vk build --state-dir` to name the one the boot will use"
                ),
            },
            // After replacement, `current_exe` can return a `… (deleted)` path that no longer
            // opens. Refuse it instead of binding nothing into the guest.
            "VK_SELF" if !self.vk_self.is_file() => bail!(
                "compose references ${{{name}}}, but {} is gone — the running vk was \
                 replaced or removed since it started",
                self.vk_self.display()
            ),
            "VK_SELF" => path_value(name, &self.vk_self),
            "VK_UID" => Ok(self.uid.to_string()),
            "VK_GID" => Ok(self.gid.to_string()),
            _ => bail!(
                "compose references ${{{name}}}, but the VK_ namespace is reserved for the \
                 builtins ({})",
                BUILTIN_NAMES.join(", ")
            ),
        }
    }
}

/// Where the host's named volumes are kept: `$XDG_DATA_HOME/virtkit/volumes`, else
/// `~/.local/share/virtkit/volumes`, whatever the configured state directory.
pub fn host_volumes_dir() -> Option<PathBuf> {
    host_volumes(&|name| std::env::var_os(name))
}

/// Match `vk_registry::cachehome::data_base` by using only absolute paths from `var`.
/// Prefer `$XDG_DATA_HOME/virtkit/volumes`, then `$HOME/.local/share/virtkit/volumes`.
fn host_volumes(var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let absolute = |v: std::ffi::OsString| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
    let data = var("XDG_DATA_HOME").and_then(absolute).or_else(|| {
        var("HOME")
            .and_then(absolute)
            .map(|home| home.join(".local").join("share"))
    })?;
    Some(data.join("virtkit").join("volumes"))
}

/// Validate a builtin path for interpolation. The short volume syntax reparses `:` as a
/// field separator and newlines as additional binds, so paths containing either are unsafe.
///
/// The splitter also trims leading and trailing whitespace, which could change the bound
/// path. Interior whitespace survives volume parsing, but references in `command:` or
/// `entrypoint:` strings still need shell-style quoting.
fn path_value(name: &str, p: &Path) -> Result<String> {
    let s = p
        .to_str()
        .with_context(|| format!("${{{name}}} is {} — not valid UTF-8", p.display()))?;
    if let Some(bad) = s.chars().find(|c| *c == ':' || *c == '\n') {
        bail!(
            "${{{name}}} is {s:?}: a {bad:?} in it cannot survive the `host:guest[:mode]` \
             volume syntax — give the run a path without one"
        );
    }
    if s != s.trim() {
        bail!(
            "${{{name}}} is {s:?}: the space around it is stripped when a volume entry is \
             split, so the bind would name a different directory — give the run a path \
             without one"
        );
    }
    Ok(s.to_string())
}

/// Resolve `p` consistently before and after it exists by canonicalizing its deepest
/// existing ancestor and appending missing components. A missing component later created
/// as a symlink resolves to its target once present.
///
/// This keeps `${VK_STATE_DIR}` identical for `vk build`, which creates nothing, and
/// `vk run`, which creates the directory first, so prebuild cache keys match the boot.
pub fn absolute(p: &Path) -> Result<PathBuf> {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .with_context(|| format!("resolving {} against the cwd", p.display()))?
            .join(p)
    };
    // Normalize `.` and `..` lexically before canonicalizing the existing prefix; otherwise
    // the result depends on how much of the path exists. A `..` after a symlink therefore
    // names the lexical parent rather than the symlink target's parent.
    let mut head = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::ParentDir if head.parent().is_some() => {
                head.pop();
            }
            other => head.push(other),
        }
    }
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(&head) {
            Ok(mut abs) => {
                abs.extend(missing.iter().rev());
                return Ok(abs);
            }
            // Anything but "not there yet" — a denied traversal, a symlink loop, a
            // non-directory component — is a real failure, not a path to keep trimming.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("resolving {}", head.display()));
            }
            Err(_) => {
                let Some(name) = head.file_name().map(|n| n.to_os_string()) else {
                    // Trimmed all the way to `/` (or to a `..` above it) and it still does
                    // not resolve: there is nothing left to strip.
                    return Ok(head);
                };
                missing.push(name);
                head.pop();
            }
        }
    }
}

/// Load + map a compose file. `base` (the file's directory) anchors every relative
/// path: build contexts, Dockerfiles, bind-mount sources, and `env_file`s. Variable references
/// (`$VAR`, `${VAR}`, `${VAR:-default}`) are interpolated first, docker-compose
/// style — from the process environment layered over a sibling `.env` (the process
/// env wins) — so machine-specific values (a repo path, a uid) stay out of the
/// committed file. `builtins` additionally answers the reserved `${VK_*}` names (see
/// [`Builtins`]); `None` makes any reference to one an error.
pub fn load(path: &Path, builtins: Option<&Builtins>) -> Result<Vec<Unit>> {
    Ok(load_text(path, builtins)?.0)
}

/// Like [`load`], also returning the text it parsed, for a caller that records what it read.
pub fn load_text(path: &Path, builtins: Option<&Builtins>) -> Result<(Vec<Unit>, String)> {
    let raw = read_compose(path)?;
    let mut units = parse_with_env(&raw, path, &|name| std::env::var(name).ok(), builtins)?;
    // The file is the caller's own, so its `env_file` paths need no vetting.
    for unit in &mut units {
        resolve_env_files(unit)?;
    }
    Ok((units, raw))
}

/// Like `load`, but the caller supplies how a `${VAR}` name resolves against the *ambient*
/// environment (the sibling `.env` is still layered underneath, ambient winning per docker
/// precedence). The GitLab executor passes a resolver restricted to job (`CUSTOM_ENV_*`)
/// variables, so an untrusted committed compose file cannot interpolate runner-level secrets
/// out of the executor's process environment.
///
/// Leaves each unit's `env_file`s unread so the caller can vet their paths before calling
/// [`resolve_env_files`].
pub fn load_with_env(
    path: &Path,
    ambient: &dyn Fn(&str) -> Option<String>,
    builtins: Option<&Builtins>,
) -> Result<Vec<Unit>> {
    parse_with_env(&read_compose(path)?, path, ambient, builtins)
}

fn read_compose(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// [`load_with_env`] over `raw`, the text of the compose file at `path`.
fn parse_with_env(
    raw: &str,
    path: &Path,
    ambient: &dyn Fn(&str) -> Option<String>,
    builtins: Option<&Builtins>,
) -> Result<Vec<Unit>> {
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let dotenv = load_dotenv(base)?;
    // Reject collisions instead of silently ignoring the user's value or letting it redirect
    // a vk-owned mount. When builtins are withheld, references already fail, so definitions
    // remain harmless. Reserve only the five names: unrelated `VK_` variables such as
    // `VK_DEV_CPUS` and `VK_CACHE` may legitimately appear in a sibling `.env`.
    if builtins.is_some() {
        for name in BUILTIN_NAMES {
            if ambient(name).is_some() {
                bail!("{name} is reserved for vk's own value — unset it in the environment");
            }
            if dotenv.iter().any(|(k, _)| k == name) {
                bail!(
                    "{name} is reserved for vk's own value — remove it from {}",
                    base.join(".env").display()
                );
            }
        }
    }
    let resolve = |name: &str| {
        // ambient environment first (docker precedence), then the sibling .env. A
        // set-but-empty ambient value wins over a .env value — and, being empty, is
        // then treated as unset by `interpolate` (so it takes a default or errors).
        ambient(name).or_else(|| {
            dotenv
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        })
    };
    parse(raw, base, &resolve, builtins).with_context(|| format!("in {}", path.display()))
}

/// Strip one matching pair of leading/trailing quotes (`'` or `"`) docker-compose's
/// env_file loader would strip — nothing past that: no escape-sequence decoding
/// (`\n`, octal, …), no `$VAR` expansion. Shared with `vk run --env-file`, the same
/// convention as the `.env` [`load_dotenv`] reads.
///
/// The terminator is the first *unescaped* occurrence of the opening quote,
/// scanned left to right — not just the value's last byte — so `'it\'s here'`
/// round-trips to `it's here` (`\'`/`\"` unescape to a literal quote) instead of
/// being cut short at the embedded one; a backslash before anything else is kept
/// literal, same as compose's own scanner. A value with no opening quote,
/// unterminated quoting, or content trailing the close (`'abc'def`) is returned
/// unchanged — mismatched/malformed input is left as the raw string it always was,
/// not a hard error.
pub fn strip_env_quotes(v: &str) -> Cow<'_, str> {
    let quote = match v.as_bytes().first() {
        Some(&b @ (b'\'' | b'"')) => b as char,
        _ => return Cow::Borrowed(v),
    };

    let mut out = String::new();
    let mut escaped = false;
    for (i, c) in v.char_indices().skip(1) {
        if escaped {
            escaped = false;
            if c == quote {
                out.push(c);
            } else {
                out.push('\\');
                out.push(c);
            }
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return if i + c.len_utf8() == v.len() {
                Cow::Owned(out) // the terminator is the value's last char
            } else {
                Cow::Borrowed(v) // trailing content after the close
            };
        }
        out.push(c);
    }
    Cow::Borrowed(v) // unterminated
}

/// Load `KEY=VALUE` pairs from a `.env` beside the compose file — docker-compose's
/// interpolation source. A missing file is not an error (no vars). Blank lines and
/// `#` comments are skipped; the value is taken raw (same convention as
/// `--env-file`) past one matching pair of quotes stripped by
/// [`strip_env_quotes`] — no escape sequences, no `$VAR` expansion.
fn load_dotenv(dir: &Path) -> Result<Vec<(String, String)>> {
    read_env_file(&dir.join(".env"), false)
}

/// Add a unit's `env_file`s beneath its `environment:` entries. Later files override
/// earlier files, while `environment:` overrides every file.
///
/// Parsing stays separate so untrusted callers can vet paths first; the GitLab executor
/// confines them to the job checkout. [`load`] trusts its input and calls this immediately.
/// A caller that omits this step gets an incomplete environment instead of an unsafe read.
pub fn resolve_env_files(unit: &mut Unit) -> Result<()> {
    let mut from_files: Vec<(String, String)> = Vec::new();
    for (path, required) in std::mem::take(&mut unit.env_files) {
        for (k, v) in read_env_file(&path, required)? {
            from_files.retain(|(name, _)| name != &k);
            from_files.push((k, v));
        }
    }
    // `environment:` wins, so drop every name it already sets and keep the files underneath.
    from_files.retain(|(k, _)| !unit.environment.iter().any(|(name, _)| name == k));
    from_files.append(&mut unit.environment);
    unit.environment = from_files;
    Ok(())
}

/// Read one `KEY=VALUE` file. `required` says whether its absence is an error; the parsing
/// is the `.env` / `--env-file` convention — comments and blanks skipped, one matching pair
/// of quotes stripped, no escapes and no `$VAR` expansion. A `#` inside a value is part of
/// the value, as docker reads it.
///
/// Deliberately not the rules `dev::config::read_env_file` applies to
/// `.virtkit/local.env`: that file is vk's own, so ` #` starts a comment there, quotes take
/// escapes, and text after a closing quote is refused. These files belong to a compose
/// project, where reading them differently from docker would be the bug.
fn read_env_file(path: &Path, required: bool) -> Result<Vec<(String, String)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut vars = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        match line.split_once('=') {
            Some((k, v)) => {
                // These pairs now reach the guest environment, so reject names its shell
                // cannot export instead of passing unusable entries through.
                let k = k.trim();
                if !vk_core::runcfg::is_env_name(k) {
                    bail!(
                        "{}:{}: {k:?} is not a usable variable name",
                        path.display(),
                        n + 1
                    );
                }
                vars.push((k.to_string(), strip_env_quotes(v).into_owned()));
            }
            // Do not quote a potentially secret line in a job log; `path:line` identifies it.
            None => bail!("{}:{}: expected KEY=VALUE", path.display(), n + 1),
        }
    }
    Ok(vars)
}

/// Interpolate `$VAR`, `${VAR}` and `${VAR:-default}` in `text`, docker-compose
/// style; `$$` is a literal `$`. An unset (or empty) variable uses its `:-default`
/// when given, otherwise it is a **hard error** — unlike docker's silent empty
/// substitution, since an empty image tag or bind-mount path is always a bug that
/// should fail the boot loudly rather than mount/pull the wrong thing.
///
/// `:-default` is the only supported modifier: docker's `:?`, `:+` and the
/// colon-less `${VAR-default}` forms are rejected as a bad reference. A default is
/// taken literally (no nested references), so `${A:-${B}}` yields `${B}` verbatim.
///
/// A `VK_`-prefixed name is answered by `builtins` alone (see [`Builtins`]) — never by
/// `resolve`, and never by a `:-default`, since a builtin is either supplied or refused.
fn interpolate(
    text: &str,
    resolve: &dyn Fn(&str) -> Option<String>,
    builtins: Option<&Builtins>,
) -> Result<String> {
    // set-and-non-empty; treated as unset otherwise so `:-default` and the
    // unset-error path both fire on an empty value.
    let value = |name: &str| resolve(name).filter(|v| !v.is_empty());
    // Resolve the reserved namespace before consulting the environment. Withheld builtins
    // must fail rather than pick up a runner variable with the same name.
    let reserved = |name: &str| -> Result<String> {
        match builtins {
            Some(b) => b.value(name),
            None => bail!(
                "compose references ${{{name}}}: the VK_ builtins are supplied only to a local \
                 `vk run --compose` / `vk build --compose`"
            ),
        }
    };
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';

    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('$') => {
                chars.next();
                out.push('$');
            }
            Some('{') => {
                chars.next(); // consume '{'
                let mut name = String::new();
                let mut default: Option<String> = None;
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(':') if chars.peek() == Some(&'-') => {
                            chars.next(); // consume '-'
                            let mut d = String::new();
                            loop {
                                match chars.next() {
                                    Some('}') => break,
                                    Some(dc) => d.push(dc),
                                    None => bail!("unterminated ${{{name}...}} (missing '}}')"),
                                }
                            }
                            default = Some(d);
                            break;
                        }
                        Some(nc) if is_name(nc) => name.push(nc),
                        Some(other) => {
                            bail!("bad character {other:?} in ${{{name}...}} variable reference")
                        }
                        None => bail!("unterminated ${{{name}...}} (missing '}}')"),
                    }
                }
                if name.is_empty() {
                    bail!("empty variable reference ${{}}");
                }
                if name.starts_with("VK_") {
                    if default.is_some() {
                        bail!(
                            "${{{name}}} is a vk builtin and takes no `:-default`: it is \
                             either supplied or refused, so a default could never be used"
                        );
                    }
                    out.push_str(&reserved(&name)?);
                    continue;
                }
                match value(&name).or(default) {
                    Some(v) => out.push_str(&v),
                    None => bail!(
                        "compose references ${{{name}}} but it is unset — define it in the \
                         environment or a sibling .env, or give it a ${{{name}:-default}}"
                    ),
                }
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let mut name = String::new();
                while let Some(&nc) = chars.peek() {
                    if is_name(nc) {
                        name.push(nc);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if name.starts_with("VK_") {
                    out.push_str(&reserved(&name)?);
                    continue;
                }
                match value(&name) {
                    Some(v) => out.push_str(&v),
                    None => bail!(
                        "compose references ${name} but it is unset — define it in the \
                         environment or a sibling .env"
                    ),
                }
            }
            // a lone '$' not starting a reference (e.g. trailing, or before a space)
            _ => out.push('$'),
        }
    }
    Ok(out)
}

/// Parse + validate the compose subset (see the module docs for what is accepted).
pub fn parse(
    yaml: &str,
    base: &Path,
    resolve: &dyn Fn(&str) -> Option<String>,
    builtins: Option<&Builtins>,
) -> Result<Vec<Unit>> {
    // Interpolate on the parsed YAML *values* (never keys), then deserialize: a
    // value may expand to embedded newlines (a volume-list variable) without
    // disturbing the document structure, and `deny_unknown_fields` still runs.
    let mut doc = yaml_value(yaml)?;
    match &doc {
        serde_json::Value::Object(_) => {}
        serde_json::Value::Null => bail!("no services declared"),
        _ => bail!("a compose file is a mapping"),
    }
    interpolate_values(&mut doc, resolve, builtins)?;
    let file: ComposeFile = serde_json::from_value(doc)?;
    if file.services.is_empty() {
        bail!("no services declared");
    }
    let anchor = builtins.and_then(|b| b.persist_anchor.as_deref());
    let mut secrets = BTreeMap::new();
    for (name, secret) in file.secrets {
        let path = match (secret.file, secret.environment) {
            (Some(file), None) => base.join(file),
            (None, Some(_)) => bail!("secret {name:?}: only a `file:` source is supported"),
            (Some(_), Some(_)) => {
                bail!("secret {name:?}: give `file:`, not both `file:` and `environment:`")
            }
            (None, None) => bail!("secret {name:?}: give `file:`"),
        };
        secrets.insert(name, path);
    }
    let own_volumes = anchor
        .map(Path::to_path_buf)
        .unwrap_or_else(|| virtkit_dir(base))
        .join("volumes");
    let host_volumes = builtins.and_then(|b| b.volumes.as_deref());
    let mut volumes = BTreeMap::new();
    for (name, volume) in file.volumes {
        let declared = declare_volume(
            &name,
            volume.unwrap_or_default(),
            &own_volumes,
            host_volumes,
        )
        .with_context(|| format!("volume {name:?}"))?;
        // Two keys can name one host volume, which has one capacity.
        if let Some(size) = declared.size_mib
            && let Some((other, _)) = volumes.iter().find(|(_, v): &(_, &DeclaredVolume)| {
                v.named.key() == declared.named.key() && v.size_mib.is_some_and(|s| s != size)
            })
        {
            bail!("volumes {other:?} and {name:?} give one volume two sizes");
        }
        volumes.insert(name, declared);
    }
    let mut units = Vec::new();
    for (name, svc) in file.services {
        units.push(
            map_service(&name, svc, base, anchor, &secrets, &volumes)
                .with_context(|| format!("service {name:?}"))?,
        );
    }
    for unit in &units {
        for (dependency, condition) in &unit.wait_for {
            let waits_on_health = *condition == Condition::Healthy;
            match units.iter().find(|u| &u.name == dependency) {
                None => bail!(
                    "service {:?}: depends_on {dependency:?}, which is not declared",
                    unit.name
                ),
                Some(dep) if waits_on_health && dep.healthcheck.is_none() => bail!(
                    "service {:?}: waits for {dependency:?} to be healthy, which declares \
                     no healthcheck",
                    unit.name
                ),
                Some(_) => {}
            }
        }
    }
    Ok(units)
}

/// Shared parsing options for `vk run` and `vk dev init`. Only YAML 1.2's `true`/`false`
/// are booleans, so `off` stays a string for `x-virtkit` axes. Radix prefixes must be
/// lowercase, so `0XFF` stays a string. Unknown tags
/// (`!reset`) are errors; `!!binary` keeps its text, `.inf` and `.nan` stay strings,
/// and errors are one line.
fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        lowercase_radix_prefixes_only: true,
        reject_unsupported_tags: true,
        ignore_binary_tag_for_string: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::AsString,
        with_snippet: false,
    }
}

/// A YAML document as a node tree, its mapping keys all strings.
pub fn yaml_node(yaml: &str) -> Result<YamlNode> {
    let mut node =
        serde_saphyr::from_str_with_options(yaml, yaml_options()).map_err(plain_error)?;
    spell_wide_keys(&mut node, yaml);
    Ok(node)
}

/// Give each key read as an integer beyond 64 bits its spelling in `yaml`.
fn spell_wide_keys(node: &mut YamlNode, yaml: &str) {
    match node {
        YamlNode::Leaf(_) | YamlNode::Big(_) => {}
        YamlNode::Seq(items) => items
            .iter_mut()
            .for_each(|item| spell_wide_keys(&mut item.value, yaml)),
        YamlNode::Map(entries) => {
            for (key, value) in entries {
                if let Some(text) = key.1.take().and_then(|at| source_text(yaml, at)) {
                    key.0 = text.to_string();
                }
                spell_wide_keys(&mut value.value, yaml);
            }
        }
    }
}

/// The error without the advice serde-saphyr appends for its own callers (`, set
/// DuplicateKeyPolicy in Options if acceptable`, `; use from_multiple`).
fn plain_error(e: serde_saphyr::Error) -> anyhow::Error {
    let msg = e.to_string();
    let (text, at) = match msg.rsplit_once(" at line ") {
        Some((text, at)) => (text, Some(at)),
        None => (msg.as_str(), None),
    };
    let text = [
        ", set DuplicateKeyPolicy in Options if acceptable",
        "; use from_multiple or from_multiple_with_options",
    ]
    .iter()
    .find_map(|advice| text.strip_suffix(advice))
    .unwrap_or(text);
    match at {
        Some(at) => anyhow::anyhow!("{text} at line {at}"),
        None => anyhow::anyhow!("{text}"),
    }
}

/// A YAML value tree. Numbers with a leading zero or an `_`, or too large for 64 bits,
/// keep their source text as strings, so `UMASK: 0022` keeps its zeros. So does a boolean
/// in a case YAML 1.2 does not define (`tRuE`).
pub fn yaml_value(yaml: &str) -> Result<serde_json::Value> {
    Ok(yaml_node(yaml)?.into_json(yaml, None))
}

/// A parsed YAML node whose children retain source locations to recover number spellings.
pub enum YamlNode {
    Leaf(serde_json::Value),
    /// Decimal fallback for integers outside both `i64` and `u64`. A JSON number cannot
    /// represent them exactly in general. Use the source spelling when available.
    Big(String),
    Seq(Vec<serde_saphyr::Spanned<YamlNode>>),
    Map(Vec<(YamlKey, serde_saphyr::Spanned<YamlNode>)>),
}

/// Mapping keys must be strings. Reject `1:` and `true:`, but preserve the spelling of
/// integers outside both 64-bit ranges, such as `0x10000000000000000`.
pub struct YamlKey(pub String, Option<serde_saphyr::Location>);

/// For integers beyond 64 bits, `wide` is true and `text` holds the decimal value.
struct KeyRead {
    text: String,
    wide: bool,
}

impl YamlNode {
    /// `at` is where the node is defined: an alias or a merged key points at its anchor.
    fn into_json(self, yaml: &str, at: Option<serde_saphyr::Location>) -> serde_json::Value {
        use serde_json::Value;
        match self {
            YamlNode::Leaf(Value::Number(n)) => match at.and_then(|at| source_text(yaml, at)) {
                Some(text) if spelled_as_string(text) || (n.is_f64() && integer_shaped(text)) => {
                    Value::String(text.to_string())
                }
                _ => Value::Number(n),
            },
            YamlNode::Leaf(Value::Bool(b)) => match at.and_then(|at| source_text(yaml, at)) {
                Some(text) if !yaml_1_2_bool(text) => Value::String(text.to_string()),
                _ => Value::Bool(b),
            },
            YamlNode::Leaf(v) => v,
            YamlNode::Big(decimal) => Value::String(
                at.and_then(|at| source_text(yaml, at))
                    .map_or(decimal, str::to_string),
            ),
            YamlNode::Seq(items) => items
                .into_iter()
                .map(|item| item.value.into_json(yaml, Some(item.defined)))
                .collect(),
            YamlNode::Map(entries) => entries
                .into_iter()
                .map(|(k, v)| (k.0, v.value.into_json(yaml, Some(v.defined))))
                .collect(),
        }
    }
}

fn source_text(yaml: &str, at: serde_saphyr::Location) -> Option<&str> {
    let span = at.span();
    let start = usize::try_from(span.byte_offset()?).ok()?;
    let len = usize::try_from(span.byte_len()?).ok()?;
    yaml.get(start..start.checked_add(len)?)
}

/// `0022`, `1_000`: YAML 1.2 reads them as numbers, which drops the zeros or the `_`.
fn spelled_as_string(number: &str) -> bool {
    let digits = number.trim_start_matches(['+', '-']).as_bytes();
    number.contains('_') || matches!(digits, [b'0', d, ..] if d.is_ascii_digit())
}

fn yaml_1_2_bool(text: &str) -> bool {
    matches!(text, "true" | "True" | "TRUE" | "false" | "False" | "FALSE")
}

/// A decimal integer literal: one read as a float overflowed 64 bits and would lose digits.
fn integer_shaped(number: &str) -> bool {
    let digits = number.trim_start_matches(['+', '-']);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

impl<'de> Deserialize<'de> for KeyRead {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = KeyRead;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string key")
            }
            fn visit_str<E>(self, s: &str) -> Result<KeyRead, E> {
                let text = s.to_string();
                Ok(KeyRead { text, wide: false })
            }
            fn visit_string<E>(self, text: String) -> Result<KeyRead, E> {
                Ok(KeyRead { text, wide: false })
            }
            // Only integers outside `i64` and `u64` reach these: the others go to
            // `visit_i64` and `visit_u64`, which refuse them.
            fn visit_i128<E>(self, n: i128) -> Result<KeyRead, E> {
                let text = n.to_string();
                Ok(KeyRead { text, wide: true })
            }
            fn visit_u128<E>(self, n: u128) -> Result<KeyRead, E> {
                let text = n.to_string();
                Ok(KeyRead { text, wide: true })
            }
        }
        d.deserialize_any(Visitor)
    }
}

impl<'de> Deserialize<'de> for YamlNode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess};
        use serde_json::Value;

        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = YamlNode;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a YAML value")
            }
            fn visit_bool<E>(self, b: bool) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(Value::Bool(b)))
            }
            fn visit_i64<E>(self, n: i64) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(n.into()))
            }
            fn visit_u64<E>(self, n: u64) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(n.into()))
            }
            fn visit_i128<E>(self, n: i128) -> Result<YamlNode, E> {
                Ok(i64::try_from(n).map_or_else(
                    |_| YamlNode::Big(n.to_string()),
                    |n| YamlNode::Leaf(n.into()),
                ))
            }
            fn visit_u128<E>(self, n: u128) -> Result<YamlNode, E> {
                Ok(u64::try_from(n).map_or_else(
                    |_| YamlNode::Big(n.to_string()),
                    |n| YamlNode::Leaf(n.into()),
                ))
            }
            fn visit_f64<E: Error>(self, n: f64) -> Result<YamlNode, E> {
                serde_json::Number::from_f64(n)
                    .map(|n| YamlNode::Leaf(Value::Number(n)))
                    .ok_or_else(|| E::custom(format!("{n} is not a finite number")))
            }
            fn visit_str<E>(self, s: &str) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(s.into()))
            }
            fn visit_string<E>(self, s: String) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(s.into()))
            }
            fn visit_unit<E>(self) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(Value::Null))
            }
            fn visit_none<E>(self) -> Result<YamlNode, E> {
                Ok(YamlNode::Leaf(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<YamlNode, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(YamlNode::Seq(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<YamlNode, A::Error> {
                let mut entries = Vec::new();
                while let Some((key, value)) =
                    map.next_entry::<serde_saphyr::Spanned<KeyRead>, _>()?
                {
                    let at = key.value.wide.then_some(key.defined);
                    entries.push((YamlKey(key.value.text, at), value));
                }
                Ok(YamlNode::Map(entries))
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// Interpolate every string *value* in a parsed YAML document (mapping keys are
/// left untouched, matching docker-compose — only values carry `${VAR}`). Applied
/// before deserializing so it covers every field uniformly.
fn interpolate_values(
    v: &mut serde_json::Value,
    resolve: &dyn Fn(&str) -> Option<String>,
    builtins: Option<&Builtins>,
) -> Result<()> {
    use serde_json::Value;
    match v {
        Value::String(s) => *s = interpolate(s, resolve, builtins)?,
        Value::Array(seq) => {
            for e in seq {
                interpolate_values(e, resolve, builtins)?;
            }
        }
        Value::Object(m) => {
            for (_k, val) in m.iter_mut() {
                interpolate_values(val, resolve, builtins)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A secret target both guests can take as one file name: `/run/secrets/<target>` on Linux,
/// `C:\ProgramData\Docker\secrets\<target>` on Windows, which must stay under `MAX_PATH`
/// (260, its NUL included). Letters, digits, `.`, `_` and `-`, not starting or ending with
/// `.`, and not a Windows device name (`NUL`, `COM1.txt`...), which would write to the device
/// rather than the directory.
fn is_secret_target(target: &str) -> bool {
    const DEVICES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let stem = target
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && stem.as_bytes()[3].is_ascii_digit();
    !target.is_empty()
        && SECRETS_DIR.len() + 1 + target.len() < 260
        && !target.starts_with('.')
        && !target.ends_with('.')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !DEVICES.contains(&stem.as_str())
        && !numbered
}

/// A service name becomes a LAN hostname, so it must be a valid RFC-1123 DNS
/// label: 1–63 chars of `[a-z0-9-]` with no leading or trailing hyphen.
fn is_dns_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The bundle directory an `image:` names, resolved against the compose dir: a path (it starts
/// with `.` or `/`, which no image reference does) to a directory holding `vm.json`. `None`
/// for an image reference; an error for a path that is not a bundle.
fn bundle_image(image: &str, base: &Path) -> Result<Option<PathBuf>> {
    if !image.starts_with('.') && !image.starts_with('/') {
        return Ok(None);
    }
    let dir = base.join(image);
    if !dir.join(MANIFEST).is_file() {
        bail!(
            "image {image:?} is a path but {} holds no {}",
            dir.display(),
            MANIFEST
        );
    }
    std::fs::canonicalize(&dir)
        .map(Some)
        .with_context(|| format!("image {image:?}"))
}

/// Reject a service name compose would not boot: it must be a DNS label.
pub fn check_service_name(name: &str) -> Result<()> {
    if !is_dns_label(name) {
        bail!(
            "service name {name:?} must be a DNS label \
             ([a-z0-9-], no leading/trailing hyphen, ≤63 chars) — it becomes a LAN hostname"
        );
    }
    Ok(())
}

/// Resolved `volumes:` entry. First use creates a non-external disk at `size_mib` or
/// the default capacity.
struct DeclaredVolume {
    /// `None` for a host-wide volume in a run with no data directory: refused once a booting
    /// service mounts it.
    path: Option<PathBuf>,
    named: NamedVolume,
    size_mib: Option<u64>,
}

/// Resolve a project volume to `own/<key>.qcow2` or a host volume (`name:` or
/// `external: true`) to `host/<name>.qcow2`.
fn declare_volume(
    key: &str,
    volume: ComposeVolume,
    own: &Path,
    host: Option<&Path>,
) -> Result<DeclaredVolume> {
    if !is_volume_name(key) {
        bail!("a volume name is [A-Za-z0-9][A-Za-z0-9_.-]*");
    }
    let external = match volume.external {
        None | Some(External::Flag(Scalar::Null)) => false,
        Some(External::Legacy(_)) => {
            bail!(
                "external: expected true or false (Docker's deprecated `external: {{ name: NAME }}` \
                 is `name: NAME` with `external: true`)"
            )
        }
        Some(External::Flag(s)) => match s.into_string().to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            s => bail!("external: expected true or false, got {s:?}"),
        },
    };
    let size_mib = match volume.x_virtkit.and_then(|x| x.size) {
        None => None,
        Some(size) => {
            let size = size.into_string();
            Some(
                crate::vmm::parse_mem_mib(&size)
                    .filter(|mib| *mib > 0)
                    .with_context(|| {
                        format!("x-virtkit.size: expected e.g. 10G or 512M, got {size:?}")
                    })?,
            )
        }
    };
    if external && size_mib.is_some() {
        bail!("x-virtkit.size does not apply to an external volume: it already exists");
    }
    let name = volume
        .name
        .filter(|n| !matches!(n, Scalar::Null))
        .map(Scalar::into_string);
    let (name, path, shared) = match (external, name) {
        (false, None) => (
            key.to_string(),
            Some(own.join(format!("{key}.qcow2"))),
            false,
        ),
        (_, name) => {
            let name = name.unwrap_or_else(|| key.to_string());
            if !is_volume_name(&name) {
                bail!("name {name:?}: a volume name is [A-Za-z0-9][A-Za-z0-9_.-]*");
            }
            let path = host.map(|host| host.join(format!("{name}.qcow2")));
            (name, path, true)
        }
    };
    if name.len() > MAX_VOLUME_NAME {
        bail!("a volume name is at most {MAX_VOLUME_NAME} characters");
    }
    Ok(DeclaredVolume {
        path,
        named: NamedVolume {
            name,
            shared,
            external,
        },
        size_mib,
    })
}

/// Leave room for the `.qcow2` suffix and the temporary file's prefix and nonce.
const MAX_VOLUME_NAME: usize = 200;

/// A named volume's mount, `name:guest[:rw]`, if `spec` is one: `None` for a bind.
fn named_mount(spec: &str, declared: &BTreeMap<String, DeclaredVolume>) -> Result<Option<Volume>> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (name, guest) = match parts.as_slice() {
        [name, ..] if !is_volume_name(name) => return Ok(None),
        [name, guest] | [name, guest, "rw"] => (*name, *guest),
        [_, _, mode] => bail!(
            "volume {spec:?}: a named volume is a disk, mounted read-write: it takes no {mode:?}"
        ),
        _ => bail!("bad volume {spec:?} (want name:guest[:rw])"),
    };
    let volume = declared.get(name).with_context(|| {
        format!("volume {spec:?}: {name:?} is not declared in the top-level `volumes:`")
    })?;
    if !guest.starts_with('/') {
        bail!("volume {spec:?}: the guest path must be absolute");
    }
    if !cmdline_safe(guest) {
        bail!("volume {spec:?}: a disk's guest path may not contain ',' or whitespace");
    }
    Ok(Some(Volume {
        host: volume.path.clone().unwrap_or_default(),
        guest: guest.to_string(),
        read_only: false,
        overlay: false,
        persist: false,
        is_file: false,
        disk: true,
        socket: false,
        immutable: false,
        disk_size_mib: volume.size_mib,
        persist_backing: None,
        named: Some(volume.named.clone()),
    }))
}

/// A Docker volume name: a letter or digit, then letters, digits, `_`, `.` and `-`. No host
/// path is one: it starts with `/`, `.` or `~`.
fn is_volume_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn map_service(
    name: &str,
    svc: ComposeService,
    base: &Path,
    persist_anchor: Option<&Path>,
    declared_secrets: &BTreeMap<String, PathBuf>,
    declared_volumes: &BTreeMap<String, DeclaredVolume>,
) -> Result<Unit> {
    check_service_name(name)?;
    // Resolve one anchor for roots and overlays: the durable state dir, or `.virtkit/`
    // beside the compose file.
    let anchor = persist_anchor
        .map(Path::to_path_buf)
        .unwrap_or_else(|| virtkit_dir(base));
    let mut source = match (svc.image, svc.build) {
        (Some(image), None) => match bundle_image(&image, base)? {
            Some(dir) => Source::Bundle {
                dir,
                command: None,
                snapshot: false,
                machine: false,
            },
            None => Source::Image(image),
        },
        (None, Some(build)) => map_build(build, base)?,
        (Some(_), Some(_)) => bail!("give either image: or build:, not both"),
        (None, None) => bail!("needs image: or build:"),
    };
    // Interpolation can expand one `${LIST}` entry into several newline-separated binds;
    // empty lines disappear. An `optional` bind with an absent source returns `None`.
    let mut volumes: Vec<Volume> = svc
        .volumes
        .iter()
        .flat_map(|entry| entry.lines())
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
        .filter_map(|spec| match named_mount(spec, declared_volumes) {
            Ok(Some(volume)) => Some(Ok(volume)),
            Ok(None) => parse_volume(spec, base).transpose(),
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<_>>()?;
    // A disk can only be attached once.
    let mut seen = HashSet::new();
    for vol in &volumes {
        if let Some(named) = &vol.named
            && !seen.insert(named.key())
        {
            bail!("volume {:?} is mounted twice", named.name);
        }
    }
    // Resolve `overlay,persist` backings here: `parse_volume` (shared with `run -v`)
    // lacks the service name needed to key them under `anchor`.
    for vol in &mut volumes {
        if vol.overlay && vol.persist {
            vol.persist_backing = Some(persist_backing_path(&anchor, name, &vol.guest));
        }
    }
    let (depends_on, wait_for) = match svc.depends_on {
        Some(d) => {
            let wait_for = d.conditions()?;
            (d.into_names(), wait_for)
        }
        None => (Vec::new(), Vec::new()),
    };
    let healthcheck = svc
        .healthcheck
        .map(ComposeHealthcheck::into_check)
        .transpose()
        .context("healthcheck")?
        .flatten();
    // The hostname lands unquoted in the switch's `--host <name>=<ip>` and the guest
    // cmdline, so it gets the same DNS-label gate as the service name.
    let hostname = match svc.hostname {
        Some(h) if !is_dns_label(&h) => bail!(
            "service {name:?} hostname {h:?} must be a DNS label \
             ([a-z0-9-], no leading/trailing hyphen, ≤63 chars)"
        ),
        Some(h) => h,
        None => name.to_string(),
    };
    // The per-service axes (compose `x-virtkit`): absent key/subkey = the defaults,
    // so an unmarked service keeps today's agent-as-PID1 pinned-kernel 2-vCPU/1G boot.
    let (
        init,
        kernel,
        kernel_args,
        cpus,
        mem,
        reclaim,
        dax,
        nested,
        usb,
        nics,
        persist_root,
        smbios,
        display,
        cdroms,
        boot,
        tap,
        handoff,
        login_env,
        root,
        machine,
    ) = match svc.x_virtkit {
        Some(x) => (
            x.init()?,
            x.kernel(base)?,
            x.kernel_args()?,
            x.cpus()?,
            x.mem()?,
            x.reclaim()?,
            x.dax()?,
            x.nested()?,
            x.usb()?,
            x.nics()?,
            x.persist_root()?,
            x.smbios()?,
            x.display()?,
            x.cdroms(base)?,
            x.boot()?,
            x.tap()?,
            x.handoff()?,
            x.login_env()?,
            x.root()?,
            x.persistent()?,
        ),
        None => (
            crate::fullvm::InitSource::Default,
            crate::fullvm::KernelSource::Default,
            Vec::new(),
            None,
            None,
            None,
            None,
            false,
            Vec::new(),
            1,
            false,
            None,
            None,
            None,
            None,
            None,
            vk_core::runcfg::Handoff::default(),
            None,
            crate::fullvm::RootMode::Rw,
            false,
        ),
    };
    // Only the image's own init is handed these: an entrypoint is PID 1's argv itself, and
    // the agent never execs an init. Refused rather than ignored, like every other x-virtkit
    // key the boot cannot honor.
    if init != crate::fullvm::InitSource::Image
        && let Some(key) = handoff_key(&handoff, root)
    {
        bail!("service {name:?}: {key} needs `init: image`, not `init: {init}`");
    }
    // Key roots by service under the same anchor as overlays, so primary and sibling
    // use the same stable path.
    let persist_root_backing = persist_root.then(|| persist_root_path(&anchor, name));
    if smbios.is_some() && !cfg!(target_arch = "x86_64") {
        bail!("service {name:?}: x-virtkit.smbios works only on an x86_64 host: remove it");
    }
    // Keep the UUID in a separate file so it survives a root reset when the image changes.
    let smbios = smbios.map(|smbios| Smbios {
        uuid_file: persist_root_backing.as_deref().map(uuid_path),
        ..smbios
    });
    // Resolve host paths but leave them unread so callers can vet untrusted compose input
    // before calling `resolve_env_files`.
    let env_files: Vec<(PathBuf, bool)> = svc
        .env_file
        .iter()
        .flat_map(EnvFile::entries)
        .map(|(file, required)| (base.join(file), required))
        .collect();
    let mut environment: Vec<(String, String)> = Vec::new();
    for (k, v) in svc.environment.map(Env::into_pairs).unwrap_or_default() {
        environment.retain(|(name, _)| name != &k);
        environment.push((k, v));
    }
    let secrets = service_secrets(svc.secrets, declared_secrets)?;
    if machine && !matches!(source, Source::Bundle { .. }) {
        bail!(
            "service {name:?}: x-virtkit.persistent (formerly x-virtkit.machine) requires a bundle \
             directory. Set `image:` to a path such as ./win that contains vm.json, or remove \
             x-virtkit.persistent"
        );
    }
    let cd_keys = [
        (cdroms.is_some(), "x-virtkit.cdroms"),
        (boot.is_some(), "x-virtkit.boot"),
    ];
    if !machine && let Some((_, key)) = cd_keys.iter().find(|(set, _)| *set) {
        bail!(
            "service {name:?} cannot use {key} without persistent disks: set \
             `x-virtkit.persistent: true` and set `image` to a bundle directory"
        );
    }
    if display.is_some() && !matches!(source, Source::Bundle { .. }) {
        bail!(
            "service {name:?} cannot use x-virtkit.display: remove the setting or set `image` to \
             a UEFI bundle directory"
        );
    }
    let command = match &mut source {
        Source::Bundle {
            command,
            machine: is_machine,
            ..
        } => {
            *is_machine = machine;
            // A machine skips the provisioning that would consume these settings.
            let provisioned = [
                (svc.command.is_some(), "command"),
                (!environment.is_empty(), "environment"),
                (!env_files.is_empty(), "env_file"),
                (!secrets.is_empty(), "secrets"),
            ];
            if machine && let Some((_, key)) = provisioned.iter().find(|(set, _)| *set) {
                bail!(
                    "service {name:?} is a machine, which runs no provisioning to take its \
                     `{key}`"
                );
            }
            let unsupported = [
                (!volumes.is_empty(), "volumes"),
                (svc.entrypoint.is_some(), "entrypoint"),
                (svc.user.is_some(), "user"),
                (init != crate::fullvm::InitSource::Default, "x-virtkit.init"),
                (
                    kernel != crate::fullvm::KernelSource::Default,
                    "x-virtkit.kernel",
                ),
                (!kernel_args.is_empty(), "x-virtkit.kernel_args"),
                // Machines use the same memory reclaim policy as standalone bundles.
                (reclaim.is_some() && !machine, "x-virtkit.reclaim"),
                (dax.is_some(), "x-virtkit.dax"),
                (nested, "x-virtkit.nested"),
                (nics != 1, "x-virtkit.nics"),
                (persist_root, "x-virtkit.persist_root"),
                (smbios.is_some(), "x-virtkit.smbios"),
                (login_env.is_some(), "x-virtkit.login_env"),
            ];
            if let Some((_, key)) = unsupported.iter().find(|(set, _)| *set) {
                bail!("service {name:?} boots a bundle, which takes no `{key}`");
            }
            *command = svc.command;
            None
        }
        _ => svc.command.map(Cmd::into_argv).transpose()?,
    };
    // MicroVMs use read-only single-file binds. Provisioning copies secrets into bundle guests.
    if !matches!(source, Source::Bundle { .. }) {
        volumes.extend(secrets.iter().map(|secret| Volume {
            host: secret.file.clone(),
            guest: format!("/run/secrets/{}", secret.target),
            read_only: true,
            overlay: false,
            persist: false,
            is_file: true,
            disk: false,
            socket: false,
            immutable: false,
            disk_size_mib: None,
            persist_backing: None,
            named: None,
        }));
    }
    Ok(Unit {
        name: name.to_string(),
        hostname,
        source,
        environment,
        env_files,
        entrypoint: svc.entrypoint.map(Cmd::into_argv).transpose()?,
        command,
        user: svc.user,
        depends_on,
        volumes,
        profiles: svc.profiles,
        init,
        kernel,
        kernel_args,
        cpus,
        mem,
        reclaim,
        dax,
        nested,
        usb,
        nics,
        persist_root_backing,
        smbios,
        display,
        cdroms,
        boot,
        tap,
        handoff,
        login_env,
        root,
        secrets,
        healthcheck,
        wait_for,
    })
}

/// Resolve a service's `secrets:` entries against the top-level `declared` ones.
fn service_secrets(
    entries: Vec<ServiceSecret>,
    declared: &BTreeMap<String, PathBuf>,
) -> Result<Vec<Secret>> {
    let mut targets = HashSet::new();
    let mut secrets = Vec::new();
    for entry in entries {
        let (source, target) = match entry {
            ServiceSecret::Name(name) => (name.clone(), name),
            ServiceSecret::Long(l) => {
                for (key, given) in [("uid", &l.uid), ("gid", &l.gid), ("mode", &l.mode)] {
                    if given.is_some() {
                        bail!("secret {:?}: `{key}` is not supported", l.source);
                    }
                }
                let target = l.target.unwrap_or_else(|| l.source.clone());
                (l.source, target)
            }
        };
        let file = declared
            .get(&source)
            .with_context(|| format!("secret {source:?} is not declared under `secrets:`"))?;
        if !is_secret_target(&target) {
            bail!(
                "secret {source:?}: target {target:?} must be a plain file name \
                 (letters, digits, `.`, `_`, `-`; not a Windows device name)"
            );
        }
        if !file.is_file() {
            bail!("secret {source:?}: {} is not a file", file.display());
        }
        if !file_bind_name_ok(file) {
            bail!(
                "secret {source:?}: the file name of {} may not contain ',', ':' or whitespace",
                file.display()
            );
        }
        if !targets.insert(target.clone()) {
            bail!("two secrets have the target {target:?}");
        }
        secrets.push(Secret {
            target,
            file: file.clone(),
        });
    }
    Ok(secrets)
}

fn map_build(build: serde_json::Value, base: &Path) -> Result<Source> {
    let spec = match build {
        // `build: <dir>` is the compose shorthand for a context dir. The mapping
        // form is dispatched explicitly (not via an untagged enum) so an unknown
        // build key errors naming that key, like every other unsupported key.
        serde_json::Value::String(dir) => BuildSpec {
            context: Some(dir.into()),
            ..Default::default()
        },
        other => serde_json::from_value(other).context("build:")?,
    };
    let context = base.join(spec.context.as_deref().unwrap_or(Path::new(".")));
    let dockerfiles: Vec<PathBuf> = match spec.dockerfile {
        None => vec![context.join("Dockerfile")],
        Some(OneOrMany::One(f)) => vec![context.join(f)],
        Some(OneOrMany::Many(fs)) => {
            if fs.is_empty() {
                bail!("build.dockerfile: empty list");
            }
            fs.into_iter().map(|f| context.join(f)).collect()
        }
    };
    let build_contexts = spec
        .additional_contexts
        .map(Env::into_pairs)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| {
            // A nameless context is unreachable — no `COPY --from=` can spell it — so the
            // `COPY` it was meant for would resolve as an image ref and fail inside the build.
            if name.is_empty() {
                bail!("build.additional_contexts: an entry needs a name ({value:?})");
            }
            // Only a directory is a context here: compose's remote forms would silently be
            // taken for a relative path and fail deep inside the build instead.
            if value.contains("://")
                || ["service:", "target:", "docker-image:", "oci-layout:"]
                    .iter()
                    .any(|p| value.starts_with(p))
            {
                bail!(
                    "build.additional_contexts {name}: only a directory is supported, got {value:?}"
                );
            }
            if value.is_empty() {
                bail!("build.additional_contexts {name}: empty directory");
            }
            Ok((name, base.join(value)))
        })
        .collect::<Result<Vec<_>>>()?;
    // The list form can name one context twice, where the map form cannot. Caught here so it
    // reports in compose's own vocabulary rather than as a bare build-context clash later.
    for (i, (name, _)) in build_contexts.iter().enumerate() {
        if build_contexts[..i].iter().any(|(seen, _)| seen == name) {
            bail!("build.additional_contexts {name}: declared more than once");
        }
    }
    Ok(Source::Build {
        dockerfiles,
        context,
        build_contexts,
        target: spec.target,
        args: spec.args.map(Env::into_pairs).unwrap_or_default(),
    })
}

/// A guest path with its `.` and redundant separators collapsed, for comparing two of them.
/// The guest filesystem cannot be canonicalized from the host; this handles plausible
/// compose spellings, not adversarial `..` components.
pub fn normalized_guest(path: &str) -> PathBuf {
    Path::new(path).components().collect()
}

/// Whether a value fits in a comma-joined, whitespace-delimited kernel-cmdline field.
/// Callers validate ':' according to their field format.
fn cmdline_safe(s: &str) -> bool {
    !s.contains(',') && !s.contains(char::is_whitespace)
}

/// Whether a single-file bind's host file name is safe in `VIRTKIT_SYMLINKS`
/// (`src:dest[,src:dest]`), whose `src` ends with that name.
fn file_bind_name_ok(host: &Path) -> bool {
    host.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| cmdline_safe(n) && !n.contains(':'))
}

/// Parse a bind mount:
/// `host:guest[:(ro|rw|overlay[,persist]|socket)[,optional]|:disk[,size=SIZE]]`.
/// A named volume (`name:guest`) is refused here: only a compose file's top-level `volumes:`
/// declares one. `Ok(None)` means an `optional` bind's source is absent. `run -v/--volume`
/// uses the same syntax, resolved from the caller's cwd rather than the compose file's
/// directory. `size=` also sizes an `overlay,persist` upper's backing ext4.
pub fn parse_volume(spec: &str, base: &Path) -> Result<Option<Volume>> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (host, guest, mode_field) = match parts.as_slice() {
        [h, g] => (*h, *g, "rw"),
        [h, g, m] => (*h, *g, *m),
        _ => bail!(
            "bad volume {spec:?} \
             (want host:guest[:(ro|rw|overlay[,persist]|socket)[,optional][,immutable]\
             |:disk[,size=SIZE]])"
        ),
    };
    if is_volume_name(host) {
        bail!(
            "volume {spec:?}: a named volume is declared in a compose file's top-level \
             `volumes:` (bind-mount a path here)"
        );
    }
    if !(host.starts_with('/') || host.starts_with('.') || host.starts_with('~')) {
        bail!("volume {spec:?}: a bind's host path starts with / or .");
    }
    if host.starts_with('~') {
        bail!("volume {spec:?}: ~ expansion is not supported (use an absolute path)");
    }
    // The mode field is a keyword plus optional comma `key=value` refinements — mirroring
    // `docker run --mount`'s style for the one case (disk's `size=`) where a bare flag isn't
    // enough. `overlay` exports the share read-only and mounts it as an overlayfs lower layer
    // guest-side (writes go to a guest tmpfs, never back to the host tree). `disk` skips
    // virtiofs entirely — see [`Volume::disk`]; so does `socket` — see [`Volume::socket`].
    let mut mode_parts = mode_field.split(',');
    let mode = mode_parts.next().unwrap_or("rw");
    let (read_only, overlay, disk, mut socket) = match mode {
        "ro" => (true, false, false, false),
        "rw" => (false, false, false, false),
        "overlay" => (true, true, false, false),
        // No `disk,ro` yet — a disk volume is always attached read-write.
        "disk" => (false, false, true, false),
        "socket" => (false, false, false, true),
        other => bail!(
            "volume {spec:?}: unsupported mode {other:?} (want ro, rw, overlay, disk or \
             socket; an option follows the mode, as in rw,optional)"
        ),
    };
    let mut disk_size_mib = None;
    let mut optional = false;
    let mut persist = false;
    let mut immutable = false;
    let mut saw_size = false;
    for opt in mode_parts {
        // Parsed regardless of order (`overlay,persist,size=` and `overlay,size=,persist` both
        // mean the same); applicability is checked once, after the flags are all known.
        if let Some(size) = opt.strip_prefix("size=") {
            if saw_size {
                bail!("volume {spec:?}: size= given more than once");
            }
            saw_size = true;
            disk_size_mib = Some(
                crate::vmm::parse_mem_mib(size)
                    .filter(|mib| *mib > 0)
                    .with_context(|| {
                        format!("volume {spec:?}: bad disk size {size:?} (want e.g. 10G, 512M)")
                    })?,
            );
            continue;
        }
        match opt {
            // A disk volume creates its backing file the first time it is used, so it has
            // no absent source for `optional` to skip.
            "optional" if disk => bail!(
                "volume {spec:?}: optional does not apply to disk mode \
                 (a missing backing file is created)"
            ),
            "optional" if optional => bail!("volume {spec:?}: optional given more than once"),
            "optional" => optional = true,
            // `persist` moves an overlay's writable upper onto disk; nothing to persist without
            // an overlay, so it is an overlay-only refinement.
            "persist" if !overlay => bail!(
                "volume {spec:?}: persist applies to overlay mode only \
                 (it makes an overlay's writable upper survive across boots)"
            ),
            "persist" if persist => bail!("volume {spec:?}: persist given more than once"),
            "persist" => persist = true,
            // The guest keeps what it cached for its whole life, so it must be a tree the
            // host cannot change under it: one it shares read-only.
            "immutable" if !read_only => bail!(
                "volume {spec:?}: immutable applies to ro and overlay modes only \
                 (the guest caches the tree for its whole life, so the host must not write it)"
            ),
            "immutable" if immutable => {
                bail!("volume {spec:?}: immutable given more than once")
            }
            "immutable" => immutable = true,
            other => bail!(
                "volume {spec:?}: unknown option {other:?} \
                 (want optional, persist, immutable, or size=SIZE)"
            ),
        }
    }
    // `size=` sizes a freshly created backing disk, which only `disk` and `overlay,persist` have.
    if saw_size && !(disk || persist) {
        bail!(
            "volume {spec:?}: size= applies to disk or overlay,persist mode (it sizes the backing disk)"
        );
    }
    if !guest.starts_with('/') {
        bail!("volume {spec:?}: the guest path must be absolute");
    }
    let host = base.join(host);
    // One stat determines whether an `optional` source exists and whether it is a file.
    let meta = std::fs::metadata(&host);
    if optional {
        match &meta {
            Ok(_) => {}
            // Skip a genuinely absent source.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(&host).is_err() =>
            {
                return Ok(None);
            }
            // A dangling symlink exists but points nowhere. Keep the bind so
            // [`require_share_source`] reports it at boot.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // A denied lookup or symlink loop does not prove absence. Skipping it would hide
            // a host misconfiguration.
            Err(e) => bail!("volume {spec:?}: cannot stat {}: {e}", host.display()),
        }
    }
    // A host socket cannot be mounted or meaningfully shared, so a bare socket source implies
    // `:socket`. Reject explicit incompatible modes instead of attempting a share.
    use std::os::unix::fs::FileTypeExt;
    let is_socket = meta.as_ref().is_ok_and(|m| m.file_type().is_socket());
    if is_socket && !socket {
        // `rw` denotes a bare `host:guest` here; every other mode was explicit. `optional`
        // is orthogonal and has already been removed from `mode`.
        if mode == "rw" {
            socket = true;
        } else {
            bail!(
                "volume {spec:?}: the host path is a unix socket, which is forwarded, not \
                 shared — use mode `socket` (it takes no ro/overlay/disk)"
            );
        }
    }
    if socket {
        if meta.as_ref().is_ok_and(|m| !m.file_type().is_socket()) {
            bail!("volume {spec:?}: socket mode needs a unix socket as its host path");
        }
        // The guest path occupies one `guest:port` cmdline entry and cannot contain its
        // separators. The three-way split above already rejects ':'.
        if !cmdline_safe(guest) || guest.contains(':') {
            bail!(
                "volume {spec:?}: a socket volume's guest path may not contain ',', ':' or \
                 whitespace"
            );
        }
    }
    // A single-file bind when the source resolves to a regular file (a missing/dir source
    // stays a directory share, the prior behavior). A disk volume's host path is its own
    // backing file, not a single-file bind — never virtiofs-shared, so this stays false even
    // once a previous boot's file is sitting there.
    let is_file = !disk && meta.as_ref().map(|m| m.is_file()).unwrap_or(false);
    if overlay && is_file {
        bail!("volume {spec:?}: overlay mode needs a directory source, not a single file");
    }
    if is_file && !(file_bind_name_ok(&host) && cmdline_safe(guest)) {
        bail!(
            "volume {spec:?}: a single-file bind's host file name and guest path may not \
             contain ',' or whitespace"
        );
    }
    if disk && !cmdline_safe(guest) {
        bail!("volume {spec:?}: a disk's guest path may not contain ',' or whitespace");
    }
    if disk && meta.as_ref().is_ok_and(|m| m.is_dir()) {
        bail!("volume {spec:?}: disk mode needs a file source (or none yet), not a directory");
    }
    Ok(Some(Volume {
        host,
        guest: guest.to_string(),
        read_only,
        overlay,
        persist,
        immutable,
        is_file,
        disk,
        socket,
        disk_size_mib,
        // Anchored on the compose file and keyed by service name, so it can only be settled
        // once the owning service is known — [`map_service`] fills it in.
        persist_backing: None,
        named: None,
    }))
}

/// Formatted capacity for a fresh `disk` volume with no explicit `size=` — generous because
/// only written clusters cost host disk: double `run::SCRATCH_DISK_FREE_BLOCKS`'s 32 GiB,
/// since a `disk` volume's content is meant to survive indefinitely rather than get discarded
/// after one build.
const DEFAULT_DISK_VOLUME_MIB: u64 = 65536; // 64 GiB

/// Resolve a `disk` volume's backing file, creating and formatting it if this is the first
/// use. An existing file is trusted as-is — whatever ext4 a previous boot left there — so the
/// volume's content survives across runs; only a missing file gets sized (from
/// `disk_size_mib`, else [`DEFAULT_DISK_VOLUME_MIB`]) and formatted. No-op, and no-ops safely,
/// on a non-`disk` volume.
pub fn ensure_disk_backing(vol: &Volume) -> Result<()> {
    if !vol.disk || vol.host.exists() {
        return Ok(());
    }
    if let Some(named) = &vol.named {
        named.check_available(&vol.host)?;
    }
    create_qcow2_ext4(&vol.host, vol.disk_size_mib)
        .with_context(|| format!("disk volume {}", vol.host.display()))
}

/// Create and format a fresh qcow2-backed ext4 at `target`, sized `size_mib` (else
/// [`DEFAULT_DISK_VOLUME_MIB`]). Shared by `disk` volumes and `overlay,persist` uppers.
/// Callers skip an existing `target`.
///
/// Built into a same-directory temp file first, then published with a hard link — which fails
/// with `AlreadyExists` rather than silently overwriting a file a racing boot already
/// published. Sync the temp file before linking it so a crash during formatting or a power
/// loss afterward cannot leave a partial `target` that later boots trust. The temp file can't
/// follow a symlink planted at its path (`create_new`), and the published file is `0600`
/// before any filesystem bytes land, since it may end up holding whatever a service writes into
/// it (e.g. a database's data directory).
///
/// Backing files are qcow2, formatted in place: only the filesystem's own clusters get
/// allocated and the file grows as the guest writes, with no raw image — and so no reliance on
/// sparse files — at any point. `Disk::for_image` detects and attaches legacy raw ext4 files.
fn create_qcow2_ext4(target: &Path, size_mib: Option<u64>) -> Result<()> {
    let parent = target
        .parent()
        .with_context(|| format!("backing file {}: no parent directory", target.display()))?;
    // The directories to create, innermost first.
    let missing: Vec<&Path> = parent.ancestors().take_while(|d| !d.exists()).collect();
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;

    let mib = size_mib.unwrap_or(DEFAULT_DISK_VOLUME_MIB);
    // ext4.rs's writer works in fixed 4 KiB blocks.
    let free_blocks = mib
        .checked_mul(1024 * 1024 / 4096)
        .with_context(|| format!("backing file {}: size={mib}M overflows", target.display()))?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("backing file {}: bad file name", target.display()))?;
    let tmp_prefix = format!(".{file_name}.vk-disk-tmp-");
    remove_stale_temps(parent, &tmp_prefix);
    let tmp = parent.join(format!("{tmp_prefix}{}", vk_host::scratch::random_nonce()?));
    // `Qcow2Writer::create` makes `tmp` itself (`create_new`, refusing a planted path), born
    // 0600 — the file may end up holding whatever a service stores in it.
    let publish = crate::ext4::build_empty_journaled_qcow2(&tmp, free_blocks, 0o600)
        .with_context(|| format!("formatting backing file {}", target.display()))
        .and_then(|()| sync_path(&tmp))
        .and_then(|()| match std::fs::hard_link(&tmp, target) {
            // Sync the new link and each newly created directory entry.
            Ok(()) => std::iter::once(parent)
                .chain(missing.iter().filter_map(|d| d.parent()))
                .filter(|d| !d.as_os_str().is_empty())
                .try_for_each(sync_path),
            // A racing boot published it first; its file is as good as ours would have been.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => {
                Err(e).with_context(|| format!("publishing backing file {}", target.display()))
            }
        });
    let _ = std::fs::remove_file(&tmp);
    publish
}

/// Flush a file or directory to the disk.
fn sync_path(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("syncing {}", path.display()))
}

/// Best-effort cleanup of interrupted builds. Remove files in `parent` with `prefix`
/// and an mtime over 24 hours old. Another boot may still be formatting newer files.
fn remove_stale_temps(parent: &Path, prefix: &str) {
    const STALE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
    for entry in std::fs::read_dir(parent).into_iter().flatten().flatten() {
        let ours = entry.file_name().to_string_lossy().starts_with(prefix);
        let stale = || {
            let modified = entry.metadata().and_then(|m| m.modified());
            modified.is_ok_and(|m| m.elapsed().is_ok_and(|age| age > STALE))
        };
        if ours && stale() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Fallback anchor when the run has no durable state dir: `<compose dir>/.virtkit`.
/// Reuse the compose directory for the vk convention `.virtkit/compose.yaml` to avoid
/// nesting `.virtkit/.virtkit/`.
fn virtkit_dir(base: &Path) -> PathBuf {
    if base.ends_with(".virtkit") {
        base.to_path_buf()
    } else {
        base.join(".virtkit")
    }
}

/// The auto-managed backing file for one service's `overlay,persist` upper: under
/// `<anchor>/overlays/<service>/`, named `<guest-slug>-<hash>.qcow2`. The service is its
/// own path component (a DNS label, so unique and collision-free) rather than a `<service>-`
/// prefix, so a hyphenated name can't collide with a sibling's slug (`db-primary` with `/data`
/// vs `db` with `/primary/data`); the guest-path hash disambiguates two paths that fold to the
/// same lossy slug within one service (`/a/b` vs `/a-b`). [`map_service`] resolves `anchor`
/// to a durable state dir or the compose file's [`virtkit_dir`]; both survive restart and down/up.
fn persist_backing_path(anchor: &Path, service: &str, guest: &str) -> PathBuf {
    anchor.join("overlays").join(service).join(format!(
        "{}-{}.qcow2",
        guest_slug(guest),
        short_hash(guest)
    ))
}

/// A short hex hash of `s`, appended to a lossy [`guest_slug`] so two distinct guest paths that
/// slug to the same string still get distinct backing files. 32 bits is ample to keep the
/// handful of mount points in one service apart.
fn short_hash(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Auto-managed `persist_root` backing at `<anchor>/roots/<service>.qcow2`.
/// Shares [`persist_backing_path`]'s anchor to survive restart and down/up.
fn persist_root_path(anchor: &Path, service: &str) -> PathBuf {
    anchor.join("roots").join(format!("{service}.qcow2"))
}

/// Store the generated SMBIOS UUID beside the persistent root at `<backing>.uuid`.
fn uuid_path(backing: &Path) -> PathBuf {
    let mut s = backing.as_os_str().to_os_string();
    s.push(".uuid");
    PathBuf::from(s)
}

/// Fold a guest mount path to one filesystem-safe path component: every run of characters
/// outside `[A-Za-z0-9._-]` (the leading `/` and each separator included) collapses to a single
/// `-`, so `/var/lib/pgsql` becomes `var-lib-pgsql`. A path that folds to nothing is `root`.
fn guest_slug(guest: &str) -> String {
    let mut s = String::new();
    for c in guest.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            s.push(c);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    let s = s.trim_matches('-');
    if s.is_empty() {
        "root".to_string()
    } else {
        s.to_string()
    }
}

/// Ensure the backing ext4 for an `overlay,persist` upper exists and is coherent with the layer
/// beneath it, returning its path. The upper is reset — recreated empty — when `root_image_id`
/// (the service's base image) or the overlay's lower tree has changed since it was written,
/// because a stale upper's whiteouts and copied-up files no longer match the tree they were
/// layered on. Otherwise the existing file is kept, so overlay writes survive across restarts.
///
/// The coherence key is recorded in a sibling `<backing>.baseid` sentinel. This runs only at a
/// service (re)start, never on a reboot-in-place — the keeper re-forks the same `VmSpec`, so the
/// same backing disk re-attaches and the upper's contents carry over untouched.
pub fn ensure_persist_overlay_backing(vol: &Volume, root_image_id: &str) -> Result<PathBuf> {
    let backing = vol.persist_backing.as_ref().with_context(|| {
        format!(
            "persistent overlay {}: backing path was not settled (internal error)",
            vol.guest
        )
    })?;
    let sentinel = sentinel_path(backing);
    let want = persist_coherence_key(root_image_id, &vol.host);
    let have = std::fs::read_to_string(&sentinel).ok();
    if have.as_deref() != Some(want.as_str()) {
        // Base image or lower tree changed: discard the now-incoherent upper before reuse.
        if let Err(e) = std::fs::remove_file(backing)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e)
                .with_context(|| format!("resetting stale overlay upper {}", backing.display()));
        }
        let _ = std::fs::remove_file(&sentinel);
    }
    if !backing.exists() {
        create_qcow2_ext4(backing, vol.disk_size_mib)
            .with_context(|| format!("overlay upper backing {}", backing.display()))?;
        write_sentinel(&sentinel, &want)
            .with_context(|| format!("recording overlay coherence key {}", sentinel.display()))?;
    }
    Ok(backing.clone())
}

/// The sibling sentinel recording an overlay upper's coherence key: `<backing>.baseid`.
fn sentinel_path(backing: &Path) -> PathBuf {
    let mut s = backing.as_os_str().to_os_string();
    s.push(".baseid");
    PathBuf::from(s)
}

/// Ensure a `persist_root` root disk exists at `backing` and matches the image it was
/// materialized from, returning its path. A **standalone** qcow2 — the image flattened into it,
/// no backing chain — rather than a CoW over the image: a root that outlives the run holds no
/// use-guard on the image tier, so a CoW's base could be evicted (or, for the primary, rebuilt
/// at another path) from under it. Independence costs one flatten per image version and buys
/// a root that survives restart and down/up on every boot path alike.
///
/// The image's content identity (`root_image_id`) is recorded in a sibling `<backing>.baseid`
/// sentinel; a mismatch means the image changed, so the stale root is discarded and
/// re-materialized. Like [`ensure_persist_overlay_backing`], this runs at a (re)start only —
/// a reboot-in-place re-forks the same `VmSpec` and keeps the disk as is.
pub fn ensure_persist_root(backing: &Path, image: &Path, root_image_id: &str) -> Result<PathBuf> {
    let sentinel = sentinel_path(backing);
    let want = root_coherence_key(root_image_id);
    let have = std::fs::read_to_string(&sentinel).ok();
    if have.as_deref() != Some(want.as_str()) {
        // The image changed: a root materialized from the old one is no longer this service.
        if let Err(e) = std::fs::remove_file(backing)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e)
                .with_context(|| format!("resetting stale persistent root {}", backing.display()));
        }
        let _ = std::fs::remove_file(&sentinel);
    }
    if !backing.exists() {
        let parent = backing.parent().with_context(|| {
            format!("persistent root {}: no parent directory", backing.display())
        })?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        // Flatten into a same-directory temp and publish with a hard link, exactly as a disk
        // volume is created: a crash mid-flatten leaves no half image for a later boot to trust,
        // and a racing start that published first wins (`AlreadyExists`).
        let mut tmp = backing.as_os_str().to_os_string();
        tmp.push(format!(".vk-root-tmp-{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        let _ = std::fs::remove_file(&tmp);
        let publish = (|| -> Result<()> {
            let mut w =
                crate::qcow2::materialize_standalone_open(image, &tmp, 0o600, &Default::default())
                    .with_context(|| format!("materializing the root from {}", image.display()))?;
            // Build stages are journal-less: the throwaway root only ever read them. This root
            // is written in place and outlives the run, so it gets a journal — the fix-up an
            // exported image receives — and a killed guest leaves a recoverable filesystem
            // instead of one needing a check. A no-op on an image that already has one.
            crate::ext4::add_journal_in(&mut w, &tmp.display().to_string())?;
            w.finish()
                .with_context(|| format!("writing persistent root {}", tmp.display()))?;
            match std::fs::hard_link(&tmp, backing) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(e) => Err(e)
                    .with_context(|| format!("publishing persistent root {}", backing.display())),
            }
        })();
        let _ = std::fs::remove_file(&tmp);
        publish?;
        write_sentinel(&sentinel, &want)
            .with_context(|| format!("recording root coherence key {}", sentinel.display()))?;
    }
    Ok(backing.to_path_buf())
}

/// The coherence key for a persistent root: the image's content identity alone (a root has no
/// lower tree), hex-hashed so the sentinel never carries a host path.
fn root_coherence_key(root_image_id: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(root_image_id.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Write the sentinel atomically (same-dir temp + rename), so a crash cannot leave a truncated
/// key that would match neither the old key nor a future one.
fn write_sentinel(sentinel: &Path, key: &str) -> std::io::Result<()> {
    let mut tmp = sentinel.as_os_str().to_os_string();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, key)?;
    std::fs::rename(&tmp, sentinel)
}

/// The coherence key for a persistent overlay upper: a hash of the base image identity and a
/// fingerprint of the lower tree. Any change to the base image, or a structural or metadata
/// change in the lower tree (see [`fingerprint_tree`] for exactly what is hashed — path, mode,
/// size, mtime and symlink target, not file contents), yields a new key that resets the upper on
/// the next start. The walk cost falls only on (re)starts, never on reboots-in-place.
fn persist_coherence_key(root_image_id: &str, lower: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(root_image_id.as_bytes());
    h.update([0]);
    fingerprint_tree(lower, &mut h);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Fold the lower tree into `h`: for every entry in sorted order, its relative path, mode, size,
/// mtime and (for symlinks) target — metadata only, not file contents (the lower is a
/// host-controlled read-only tree, so mode+size+mtime is enough to notice a rebuild). Directories
/// are descended; symlinks are hashed by target, not followed. Best-effort but total — an
/// unreadable directory or entry contributes its error code in place of its metadata rather than
/// vanishing from the hash, so a change that flips an entry unreadable still resets the upper, and
/// a transient blip does not silently drop it. A NUL terminator after each entry (paths hold no
/// interior NUL) keeps the encoding unambiguous.
fn fingerprint_tree(root: &Path, h: &mut impl sha2::Digest) {
    fn walk(dir: &Path, rel: &Path, h: &mut impl sha2::Digest) {
        use std::os::unix::fs::MetadataExt;
        let mut entries: Vec<_> = match std::fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(e) => {
                h.update(rel.as_os_str().as_encoded_bytes());
                h.update(format!("!readdir:{}", e.raw_os_error().unwrap_or(-1)).as_bytes());
                h.update([0]);
                return;
            }
        };
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let child = dir.join(e.file_name());
            let child_rel = rel.join(e.file_name());
            h.update(child_rel.as_os_str().as_encoded_bytes());
            let md = match std::fs::symlink_metadata(&child) {
                Ok(md) => md,
                Err(e) => {
                    h.update(format!("!stat:{}", e.raw_os_error().unwrap_or(-1)).as_bytes());
                    h.update([0]);
                    continue;
                }
            };
            h.update(md.mode().to_le_bytes());
            h.update(md.size().to_le_bytes());
            h.update(md.mtime().to_le_bytes());
            h.update(md.mtime_nsec().to_le_bytes());
            let ft = md.file_type();
            if ft.is_symlink()
                && let Ok(t) = std::fs::read_link(&child)
            {
                h.update(t.as_os_str().as_encoded_bytes());
            }
            h.update([0]);
            if ft.is_dir() {
                walk(&child, &child_rel, h);
            }
        }
    }
    walk(root, Path::new(""), h);
}

/// Validate a virtio-fs share root and return which server it needs: `true` for the
/// single-file server and `false` for the directory server.
///
/// A missing root mounts but returns `Connection refused` on every guest access. Other
/// unsupported roots fail just as completely, so reject them before boot.
pub fn require_shareable(host: &Path) -> Result<bool> {
    // Inspect without following first so symlinks can be handled explicitly.
    let link = match std::fs::symlink_metadata(host) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("the host path does not exist"),
        // Denied lookups and symlink loops are as unshareable as missing paths.
        Err(e) => bail!("cannot stat the host path: {e}"),
    };
    let shape = |m: &std::fs::Metadata| -> Result<bool> {
        if m.is_dir() {
            Ok(false)
        } else if m.is_file() {
            Ok(true)
        } else {
            // Sockets, FIFOs, and device nodes open, but the guest kernel refuses to mount a
            // non-directory share.
            bail!("the host path is neither a file nor a directory")
        }
    };
    if !link.is_symlink() {
        return shape(&link);
    }
    // The server is chosen from symlink-following metadata, so a file symlink works as a
    // single-file bind. A directory symlink fails because the directory server opens the
    // root with `O_PATH | O_NOFOLLOW` and receives the link itself, making every lookup fail.
    let target = match std::fs::metadata(host) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("the host path is a symlink that leads nowhere")
        }
        Err(e) => bail!("cannot follow the host path: {e}"),
    };
    if !target.is_file() {
        bail!("the host path is a symlink to a directory, which cannot be a share root");
    }
    Ok(true)
}

/// Validate a volume immediately before it becomes a VMM share.
///
/// Validate here instead of in [`parse_volume`]: `vk build --compose` parses the same
/// volumes without mounting them, and the source need only exist at boot. Consequently, an
/// invalid `-v` is reported after the image build. An `optional` bind is the exception:
/// its source must be checked while parsing to decide whether to keep it.
///
/// Disk volumes are exempt because [`ensure_disk_backing`] creates their backing files on
/// first use.
pub fn require_share_source(vol: &Volume) -> Result<()> {
    if vol.disk {
        return Ok(());
    }
    let at = || format!("volume {}:{}", vol.host.display(), vol.guest);
    if vol.socket {
        // This boot-time stat catches misconfiguration. `vk forward --to` resolves the path
        // per connection, so later removal or replacement is observed on the next dial.
        use std::os::unix::fs::FileTypeExt;
        return match std::fs::metadata(&vol.host) {
            Ok(m) if m.file_type().is_socket() => Ok(()),
            Ok(_) => bail!("{}: the host path is not a unix socket", at()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!("{}: the host socket does not exist", at())
            }
            Err(e) => bail!("{}: cannot stat the host socket: {e}", at()),
        };
    }
    let is_file =
        require_shareable(&vol.host).with_context(|| match std::fs::metadata(&vol.host) {
            Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
                format!("{} (a unix socket: use mode `socket`)", at())
            }
            _ => at(),
        })?;
    // Parsing records the source shape while it may not exist. Reject later changes because
    // files and directories use different share servers.
    if is_file != vol.is_file {
        bail!(
            "{}: the host path is {} — it was {} when the volume spec was read",
            at(),
            if is_file { "a file" } else { "a directory" },
            if vol.is_file { "a file" } else { "a directory" },
        );
    }
    Ok(())
}

/// Parse a `--symlink SRC:DST` spec: two absolute guest paths, split at the first
/// colon (matching the agent's VIRTKIT_SYMLINKS parser, so a `:` in DST is fine).
/// The spec rides the kernel cmdline, where ',' and whitespace are separators —
/// paths containing them are rejected rather than silently corrupting the format.
pub fn parse_symlink(spec: &str) -> Result<(String, String)> {
    match spec.split_once(':') {
        Some((src, dst)) if src.starts_with('/') && dst.starts_with('/') && cmdline_safe(spec) => {
            Ok((src.to_string(), dst.to_string()))
        }
        _ => bail!(
            "bad --symlink {spec:?} (want absolute SRC:DST guest paths; \
             ',' and whitespace are cmdline separators)"
        ),
    }
}

/// The first `x-virtkit` key set among those that only an `init: image` handoff honors, for
/// refusing them anywhere else.
pub fn handoff_key(
    handoff: &vk_core::runcfg::Handoff,
    root: crate::fullvm::RootMode,
) -> Option<&'static str> {
    if !handoff.init.is_empty() {
        Some("x-virtkit.init_argv")
    } else if !handoff.prepare.is_empty() {
        Some("x-virtkit.prepare")
    } else if root == crate::fullvm::RootMode::Ro {
        Some("x-virtkit `root: ro`")
    } else {
        None
    }
}

/// An argv the guest agent `execvp`s as it stands: a program to run, and no NUL anywhere, which
/// would cut an argument short on its way to exec.
pub fn exec_argv(argv: Vec<String>) -> Result<Vec<String>> {
    match argv.first() {
        None => bail!("an empty command names no program to run"),
        Some(prog) if prog.is_empty() => bail!("the program to run is an empty string"),
        _ => {}
    }
    if argv.iter().any(|a| a.contains('\0')) {
        bail!("an argument contains a NUL byte");
    }
    Ok(argv)
}

/// Split a compose string-form command into argv, shell-words style (like compose,
/// without running a shell): single/double quotes group words, and a backslash
/// escapes the next character — except inside single quotes, where it is literal.
pub fn shell_words(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            cur.push(c);
            started = true;
            escaped = false;
            continue;
        }
        match (quote, c) {
            // backslash escapes the next char outside quotes and inside double
            // quotes; single quotes keep it literal (handled by the arm below).
            (None, '\\') | (Some('"'), '\\') => {
                escaped = true;
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            (None, c) => {
                cur.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        bail!("unterminated quote in {s:?}");
    }
    if escaped {
        bail!("dangling backslash in {s:?}");
    }
    if started {
        out.push(cur);
    }
    Ok(out)
}

// ---- raw compose shapes (serde; unknown keys are hard errors) ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeFile {
    /// accepted and ignored: the compose spec deprecates it
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<String>,
    #[serde(default)]
    services: BTreeMap<String, ComposeService>,
    #[serde(default)]
    secrets: BTreeMap<String, ComposeSecret>,
    /// named volumes; `name:` alone (a null) declares one with no settings
    #[serde(default)]
    volumes: BTreeMap<String, Option<ComposeVolume>>,
}

/// A top-level named volume.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ComposeVolume {
    #[serde(default)]
    external: Option<External>,
    /// scalar, so `name: 123` is a name rather than a type error
    #[serde(default)]
    name: Option<Scalar>,
    #[serde(rename = "x-virtkit", default)]
    x_virtkit: Option<XVolume>,
}

/// `external` takes a flag. Reject Docker's deprecated `{ name: NAME }` form with a
/// pointer to `name:`.
#[derive(Deserialize)]
#[serde(untagged)]
enum External {
    /// scalar, not bool, for the same reason as `x-virtkit.nested`
    Flag(Scalar),
    Legacy(serde::de::IgnoredAny),
}

/// A named volume's `x-virtkit`: the capacity a new one is made with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XVolume {
    #[serde(default)]
    size: Option<Scalar>,
}

/// A top-level compose secret. Only the `file:` source is supported.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeSecret {
    file: Option<String>,
    environment: Option<String>,
}

/// A service's `secrets:` entry: the secret's name, or `{source, target}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum ServiceSecret {
    Name(String),
    Long(ServiceSecretLong),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceSecretLong {
    source: String,
    target: Option<String>,
    // Accepted only to be refused by name: an untagged enum reports any unknown key as "did
    // not match any variant".
    uid: Option<serde::de::IgnoredAny>,
    gid: Option<serde::de::IgnoredAny>,
    mode: Option<serde::de::IgnoredAny>,
}

/// A service's `env_file`: one path, or a list of paths and `{path, required}` entries.
enum EnvFile {
    One(String),
    Many(Vec<EnvFileEntry>),
}

impl<'de> Deserialize<'de> for EnvFile {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // An untagged enum would swallow an entry's "unknown key" error and report only
        // that no variant matched.
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(p) => Ok(EnvFile::One(p)),
            serde_json::Value::Array(items) => items
                .into_iter()
                .map(|v| EnvFileEntry::deserialize(v).map_err(serde::de::Error::custom))
                .collect::<Result<Vec<_>, _>>()
                .map(EnvFile::Many),
            other => Err(serde::de::Error::custom(format!(
                "env_file wants a path or a list of them, got {other:?}"
            ))),
        }
    }
}

/// One list entry: a path or `{path, required}`. Manual dispatch preserves errors for
/// misspelled mapping keys instead of letting an untagged enum fall back to a string.
enum EnvFileEntry {
    Path(String),
    Spec(EnvFileSpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvFileSpec {
    path: String,
    /// compose's default: a listed file that is not there is an error
    #[serde(default = "default_true")]
    required: bool,
}

fn default_true() -> bool {
    true
}

impl<'de> Deserialize<'de> for EnvFileEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        match value {
            serde_json::Value::String(p) => Ok(EnvFileEntry::Path(p)),
            other => EnvFileSpec::deserialize(other)
                .map(EnvFileEntry::Spec)
                .map_err(serde::de::Error::custom),
        }
    }
}

impl EnvFile {
    /// The entries in order, as (path, required).
    fn entries(&self) -> impl Iterator<Item = (&str, bool)> {
        let (one, many) = match self {
            EnvFile::One(p) => (Some((p.as_str(), true)), [].as_slice()),
            EnvFile::Many(list) => (None, list.as_slice()),
        };
        one.into_iter().chain(many.iter().map(|e| match e {
            EnvFileEntry::Path(p) => (p.as_str(), true),
            EnvFileEntry::Spec(s) => (s.path.as_str(), s.required),
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeService {
    image: Option<String>,
    /// `KEY=VALUE` files beneath `environment`. Empty `KEY:` and bare `- KEY` entries
    /// override file values with empty strings rather than importing host values.
    env_file: Option<EnvFile>,
    build: Option<serde_json::Value>,
    environment: Option<Env>,
    command: Option<Cmd>,
    entrypoint: Option<Cmd>,
    user: Option<String>,
    hostname: Option<String>,
    depends_on: Option<DependsOn>,
    healthcheck: Option<ComposeHealthcheck>,
    #[serde(default)]
    volumes: Vec<String>,
    #[serde(default)]
    profiles: Vec<String>,
    #[serde(default)]
    secrets: Vec<ServiceSecret>,
    /// vk extension: per-service init/kernel axes (compose `x-*` extension key).
    /// Only `x-virtkit` is recognized; any other `x-*` key still errors like any
    /// unsupported key (deny_unknown_fields), matching the strict-parse contract.
    #[serde(rename = "x-virtkit", default)]
    x_virtkit: Option<XVirtkit>,
}

/// Per-service `x-virtkit` settings. The init string selects a [`crate::fullvm::InitSource`].
/// The kernel string or `{from, path}` map selects a [`crate::fullvm::KernelSource`], and
/// `kernel_args` adds guest kernel arguments. `cpus` and `mem` size the guest. `reclaim` trims
/// idle page cache, `dax` sizes the shares' DAX window, `nested` enables nested
/// virtualization, `usb` passes host USB devices through, `nics` sets the NIC count,
/// `tap` attaches eth0 to a host tap, and `persistent` keeps a bundle service's VM.
/// `persist_root` keeps the root across starts, and `smbios` gives the guest SMBIOS tables with
/// a system UUID and serial number. `display` enables a bundle's screen. For persistent
/// services, `cdroms` attaches ISO images and `boot` selects the boot device.
/// With `init: image`, the guest runs `prepare`,
/// applies the `root` mount mode, then executes `init_argv` (default `/sbin/init`) as PID 1.
/// `login_env` selects the variables login shells recover, by default all unless the image is
/// PID 1.
/// Missing settings default to `Default`/unset/off/rw, and to one NIC.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XVirtkit {
    #[serde(default)]
    init: Option<String>,
    #[serde(default)]
    kernel: Option<XKernel>,
    #[serde(default)]
    kernel_args: Option<Vec<String>>,
    /// scalar, not u32: a `${VAR}` reference interpolates into a YAML string
    #[serde(default)]
    cpus: Option<Scalar>,
    #[serde(default)]
    mem: Option<Scalar>,
    #[serde(default)]
    reclaim: Option<Scalar>,
    #[serde(default)]
    dax: Option<Scalar>,
    /// scalar, not bool: `nested: true` is a YAML bool but `${VAR}` interpolates
    /// into a string, and both spellings must reach the same parse
    #[serde(default)]
    nested: Option<Scalar>,
    #[serde(default)]
    usb: Option<Vec<String>>,
    /// scalar, not u32: a `${VAR}` reference interpolates into a YAML string
    #[serde(default)]
    nics: Option<Scalar>,
    /// scalar, not bool, for the same reason as `nested`
    #[serde(default)]
    persist_root: Option<Scalar>,
    #[serde(default)]
    smbios: Option<XSmbios>,
    #[serde(default)]
    display: Option<XDisplay>,
    #[serde(default)]
    cdroms: Option<Vec<String>>,
    #[serde(default)]
    boot: Option<String>,
    #[serde(default)]
    tap: Option<XTap>,
    /// the init `init: image` execs, with its arguments: a list, or a string split like
    /// `command:`
    #[serde(default)]
    init_argv: Option<Cmd>,
    /// what the agent runs to completion before handing PID 1 to that init: a list, or a
    /// string split like `command:`
    #[serde(default)]
    prepare: Option<Cmd>,
    #[serde(default)]
    root: Option<String>,
    /// Keep `all`, a list of names or even an explicit null so [`XVirtkit::login_env`] can
    /// report invalid values by key.
    #[serde(default, deserialize_with = "as_written")]
    login_env: Option<serde_json::Value>,
    /// scalar, not bool, for the same reason as `nested`
    #[serde(default)]
    persistent: Option<Scalar>,
    /// the former name of `persistent`
    #[serde(default)]
    machine: Option<Scalar>,
}

/// Preserve explicit nulls so they remain distinguishable from missing keys.
fn as_written<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// `x-virtkit.tap`: the same spec as `vk run --tap`/`--tap-mac`/`--tap-ip`/`--tap-gw`/
/// `--tap-dns`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XTap {
    name: String,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    gw: Option<String>,
    #[serde(default)]
    dns: Vec<String>,
}

/// `x-virtkit.smbios` accepts true, false or a `{uuid, serial}` map. Match the input
/// shape as in [`XKernel`] so lists and unknown map keys get distinct errors.
enum XSmbios {
    Flag(Scalar),
    Identity(XSmbiosIdentity),
}

/// Missing fields and fields left blank after interpolation use the defaults from
/// `smbios: true`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XSmbiosIdentity {
    #[serde(default)]
    uuid: Option<Scalar>,
    #[serde(default)]
    serial: Option<Scalar>,
}

impl<'de> Deserialize<'de> for XSmbios {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let custom = <D::Error as serde::de::Error>::custom;
        match serde_json::Value::deserialize(d)? {
            // Derived deserialization would also accept a list in field order.
            serde_json::Value::Object(map) => {
                for (key, value) in &map {
                    if value.is_array() || value.is_object() {
                        return Err(custom(format!(
                            "x-virtkit.smbios.{key}: expected text, got {value}"
                        )));
                    }
                }
                XSmbiosIdentity::deserialize(serde_json::Value::Object(map))
                    .map(XSmbios::Identity)
                    .map_err(|e| custom(format!("x-virtkit.smbios: {e}")))
            }
            list @ serde_json::Value::Array(_) => Err(custom(format!(
                "x-virtkit.smbios: expected true, false or a {{uuid, serial}} map, got {list}"
            ))),
            flag => Scalar::deserialize(flag)
                .map(XSmbios::Flag)
                .map_err(|e| custom(format!("x-virtkit.smbios: {e}"))),
        }
    }
}

/// Like [`XSmbios`], `x-virtkit.display` distinguishes a boolean from a mapping by shape.
/// The mapping accepts two optional fields, `resolution` and `listen`.
enum XDisplay {
    Flag(Scalar),
    Settings(XDisplaySettings),
}

/// A missing or blank `resolution` selects the default size. A missing or blank `listen`
/// disables TCP access.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XDisplaySettings {
    #[serde(default)]
    resolution: Option<Scalar>,
    #[serde(default)]
    listen: Option<Scalar>,
}

impl XDisplay {
    fn invalid(value: &dyn std::fmt::Display) -> String {
        format!(
            "invalid x-virtkit.display value {value}: use true, false or a mapping with optional \
             `resolution` and `listen` fields"
        )
    }
}

impl<'de> Deserialize<'de> for XDisplay {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let custom = <D::Error as serde::de::Error>::custom;
        match serde_json::Value::deserialize(d)? {
            map @ serde_json::Value::Object(_) => XDisplaySettings::deserialize(map)
                .map(XDisplay::Settings)
                .map_err(|e| custom(format!("x-virtkit.display: {e}"))),
            list @ serde_json::Value::Array(_) => Err(custom(XDisplay::invalid(&list))),
            flag => Scalar::deserialize(flag)
                .map(XDisplay::Flag)
                .map_err(|e| custom(format!("x-virtkit.display: {e}"))),
        }
    }
}

/// `x-virtkit.kernel` accepts `default`, `image`, a host path, or a `{from, path}` map.
/// Dispatch by shape so an unknown map key gets its own error. An untagged enum
/// would report only that no variant matched.
enum XKernel {
    Name(String),
    Image(XKernelImage),
}

/// `from` selects the image supplying the kernel and boot modules (default: the service
/// image). `path` selects a kernel within it. An empty map means `kernel: image`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XKernelImage {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

impl<'de> Deserialize<'de> for XKernel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) => Ok(XKernel::Name(s)),
            // A derived struct would also take a list, as its fields in order.
            map @ serde_json::Value::Object(_) => XKernelImage::deserialize(map)
                .map(XKernel::Image)
                .map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!(
                "kernel wants `default`, `image`, a path or a `{{from, path}}` map, got {other}"
            ))),
        }
    }
}

/// Limit `x-virtkit.smbios.serial` to the maximum string length SMBIOS allowed before 2.7.
const MAX_SERIAL: usize = 64;

impl XVirtkit {
    /// `init: default|image|entrypoint` → [`crate::fullvm::InitSource`] (absent = Default).
    fn init(&self) -> Result<crate::fullvm::InitSource> {
        match self.init.as_deref() {
            None | Some("default") => Ok(crate::fullvm::InitSource::Default),
            Some("image") => Ok(crate::fullvm::InitSource::Image),
            Some("entrypoint") => Ok(crate::fullvm::InitSource::Entrypoint),
            Some(other) => {
                bail!(
                    "x-virtkit.init: expected \"default\", \"image\" or \"entrypoint\", \
                     got {other:?}"
                )
            }
        }
    }

    /// `init_argv`/`prepare: <argv>` → [`vk_core::runcfg::Handoff`] (absent = the image's
    /// `/sbin/init`, with nothing run before it).
    fn handoff(&self) -> Result<vk_core::runcfg::Handoff> {
        let argv = |cmd: &Option<Cmd>, key: &str| -> Result<Vec<String>> {
            match cmd {
                None => Ok(Vec::new()),
                Some(cmd) => cmd
                    .clone()
                    .into_argv()
                    .and_then(exec_argv)
                    .with_context(|| format!("x-virtkit.{key}")),
            }
        };
        Ok(vk_core::runcfg::Handoff {
            init: argv(&self.init_argv, "init_argv")?,
            prepare: argv(&self.prepare, "prepare")?,
        })
    }

    /// `usb: [<device>…]` → host USB devices the guest takes over (absent = none), each as
    /// `vk run --usb` takes it. One blank after interpolation (`"${DONGLE:-}"`) adds none.
    fn usb(&self) -> Result<Vec<String>> {
        Ok(self
            .usb
            .iter()
            .flatten()
            .map(|entry| entry.trim().to_string())
            .filter(|entry| !entry.is_empty())
            .collect())
    }

    /// `kernel_args: [<arg>…]` → extra guest kernel arguments (absent = none). Each entry may
    /// hold several, whitespace-separated; one blank after interpolation (`"${KARGS:-}"`) adds
    /// none.
    fn kernel_args(&self) -> Result<Vec<String>> {
        let entries: Vec<String> = self
            .kernel_args
            .iter()
            .flatten()
            .filter(|e| !e.trim().is_empty())
            .cloned()
            .collect();
        crate::fullvm::kernel_args(&entries).context("x-virtkit.kernel_args")
    }

    /// `root: rw|ro` → [`crate::fullvm::RootMode`] (absent = rw).
    fn root(&self) -> Result<crate::fullvm::RootMode> {
        match self.root.as_deref() {
            None | Some("rw") => Ok(crate::fullvm::RootMode::Rw),
            Some("ro") => Ok(crate::fullvm::RootMode::Ro),
            Some(other) => bail!("x-virtkit.root: expected \"rw\" or \"ro\", got {other:?}"),
        }
    }

    /// `login_env: all|[<name>…]` → [`vk_core::runcfg::LoginEnv`] (absent = `None`).
    fn login_env(&self) -> Result<Option<vk_core::runcfg::LoginEnv>> {
        let Some(value) = &self.login_env else {
            return Ok(None);
        };
        let refused = || {
            format!(
                "x-virtkit.login_env: expected \"all\" or a list of variable names, got {value}"
            )
        };
        serde_json::from_value(value.clone())
            .map(Some)
            .with_context(refused)
    }

    /// `kernel: default|image|<path>|{from: <image>, path: <path in that image>}` →
    /// [`crate::fullvm::KernelSource`] (absent = Default). Relative host paths resolve from
    /// the compose file's directory, like host volume paths. Paths starting with `~` are
    /// rejected; `from` must be an image reference and a path in an image absolute.
    fn kernel(&self, base: &Path) -> Result<crate::fullvm::KernelSource> {
        Ok(match &self.kernel {
            None => crate::fullvm::KernelSource::Default,
            Some(XKernel::Image(XKernelImage { from, path })) => {
                crate::fullvm::KernelSource::image(from.as_deref(), path.as_deref())
                    .context("x-virtkit.kernel")?
            }
            Some(XKernel::Name(s)) if s.starts_with('~') => {
                bail!("x-virtkit.kernel {s:?}: ~ expansion is not supported (use a path)")
            }
            // Infallible parser: "default"/"image" map to those variants, else a Path.
            Some(XKernel::Name(s)) => match crate::fullvm::KernelSource::parse(s).unwrap() {
                crate::fullvm::KernelSource::Path(path) => {
                    crate::fullvm::KernelSource::Path(base.join(path))
                }
                source => source,
            },
        })
    }

    /// `cpus: <n>` → the guest vCPU count (absent = the consumer's default).
    fn cpus(&self) -> Result<Option<u32>> {
        self.cpus
            .clone()
            .map(|c| {
                let s = c.into_string();
                s.parse::<u32>().ok().filter(|n| *n > 0).with_context(|| {
                    format!("x-virtkit.cpus: expected a positive count, got {s:?}")
                })
            })
            .transpose()
    }

    /// `mem: <n>G|<n>M|<MiB>` → the guest RAM size (absent = the consumer's default).
    /// Validated here so a typo fails the compose load, not a later boot.
    fn mem(&self) -> Result<Option<String>> {
        self.mem
            .clone()
            .map(|m| {
                let s = m.into_string();
                crate::vmm::parse_mem_mib(&s)
                    .filter(|mib| *mib > 0)
                    .with_context(|| {
                        format!("x-virtkit.mem: expected a non-zero <n>G, <n>M or MiB, got {s:?}")
                    })?;
                Ok(s)
            })
            .transpose()
    }

    /// `reclaim: auto|off|<n>%|<size>` → how the guest trims idle file cache (absent = the
    /// consumer's default). Validated here so a typo fails the compose load.
    fn reclaim(&self) -> Result<Option<vk_core::reclaim::Policy>> {
        self.reclaim
            .clone()
            .map(|r| {
                let s = r.into_string();
                s.parse::<vk_core::reclaim::Policy>()
                    .map_err(|e| anyhow::anyhow!("x-virtkit.reclaim: {e}"))
            })
            .transpose()
    }

    /// `dax: off|<size>` → the DAX window this guest's virtio-fs shares get (absent = the
    /// consumer's default). Validated here so a typo fails the compose load.
    fn dax(&self) -> Result<Option<crate::vmm::Dax>> {
        self.dax
            .clone()
            .map(|d| {
                let s = d.into_string();
                s.parse::<crate::vmm::Dax>()
                    .map_err(|e| anyhow::anyhow!("x-virtkit.dax: {e}"))
            })
            .transpose()
    }

    /// `nics: <n>` → how many interfaces the guest gets on the run LAN (absent = 1,
    /// eth0 alone). Capped at [`crate::vmm::MAX_NICS`] so a typo fails the compose load
    /// with the limit named, rather than exhausting the LAN's static addresses at boot.
    fn nics(&self) -> Result<u32> {
        let Some(n) = self.nics.clone().map(Scalar::into_string) else {
            return Ok(1);
        };
        let count = n
            .parse::<u32>()
            .ok()
            .filter(|c| (1..=crate::vmm::MAX_NICS).contains(c))
            .with_context(|| {
                format!(
                    "x-virtkit.nics: expected a count from 1 to {}, got {n:?}",
                    crate::vmm::MAX_NICS
                )
            })?;
        Ok(count)
    }

    /// `nested: true|false` → whether the guest can run microVMs of its own
    /// (absent = off). The host must allow nesting; that is checked at boot, where
    /// the same failure reaches a `vk run --nested` guest.
    fn nested(&self) -> Result<bool> {
        match self.nested.clone().map(Scalar::into_string) {
            None => Ok(false),
            // `True`/`TRUE` are YAML bools that already normalise to "true" on the literal
            // path, so fold case for the `${VAR}` and quoted spellings to accept the same
            // set. `yes`, `on` and `1` stay rejected: YAML 1.2 reads none of them as bools.
            Some(s) => match s.to_ascii_lowercase().as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => bail!("x-virtkit.nested: expected true or false, got {s:?}"),
            },
        }
    }

    /// `persist_root: true|false` → whether the guest's `/` is a persistent standalone disk
    /// that survives restart and down/up (absent = off: a throwaway CoW over the image, fresh
    /// every start). Same case folding as `nested`.
    fn persist_root(&self) -> Result<bool> {
        match self.persist_root.clone().map(Scalar::into_string) {
            None => Ok(false),
            Some(s) => match s.to_ascii_lowercase().as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => bail!("x-virtkit.persist_root: expected true or false, got {s:?}"),
            },
        }
    }

    /// `smbios: true|false|{uuid: <UUID>, serial: <text>}` → [`Smbios`] (absent or false = no
    /// tables). Same case folding as `nested`.
    fn smbios(&self) -> Result<Option<Smbios>> {
        let identity = match &self.smbios {
            None => return Ok(None),
            Some(XSmbios::Flag(flag)) => {
                let flag = flag.clone().into_string();
                return match flag.to_ascii_lowercase().as_str() {
                    "true" => Ok(Some(Smbios::default())),
                    "false" => Ok(None),
                    _ => bail!(
                        "x-virtkit.smbios: expected true, false or a {{uuid, serial}} map, got \
                         {flag:?}"
                    ),
                };
            }
            Some(XSmbios::Identity(identity)) => identity,
        };
        let given = |value: &Option<Scalar>| {
            value
                .clone()
                .map(Scalar::into_string)
                .filter(|s| !s.trim().is_empty())
        };
        let uuid = given(&identity.uuid)
            .map(|text| {
                parse_uuid(&text).with_context(|| {
                    format!(
                        "x-virtkit.smbios.uuid: expected a UUID such as \
                         4c4c4544-0042-3510-8054-b7c04f4a3732, neither all zeros nor all ones, \
                         got {text:?}"
                    )
                })
            })
            .transpose()?;
        let serial = given(&identity.serial);
        if let Some(serial) = &serial
            && (serial.len() > MAX_SERIAL
                || serial.trim() != serial
                || !serial.bytes().all(|b| matches!(b, b' '..=b'~')))
        {
            bail!(
                "x-virtkit.smbios.serial: expected 1 to {MAX_SERIAL} printable ASCII characters, \
                 without a space at either end, got {serial:?}"
            );
        }
        Ok(Some(Smbios {
            uuid,
            serial,
            uuid_file: None,
        }))
    }

    /// Parse `display: true|false|{resolution: <W>x<H>, listen: [<addr>:]<port>}`.
    /// As with `nested`, flags ignore ASCII case. An absent key inherits the bundle's
    /// display. An explicit `false` disables it (`Some(None)`).
    fn display(&self) -> Result<Option<Option<crate::display::Display>>> {
        let settings = match &self.display {
            None => return Ok(None),
            Some(XDisplay::Flag(flag)) => {
                let flag = flag.clone().into_string();
                return match flag.to_ascii_lowercase().as_str() {
                    "true" => Ok(Some(Some(crate::display::DEFAULT_RESOLUTION))),
                    "false" => Ok(Some(None)),
                    _ => bail!(XDisplay::invalid(&format!("{flag:?}"))),
                };
            }
            Some(XDisplay::Settings(settings)) => settings,
        };
        let given = |value: &Option<Scalar>| {
            value
                .clone()
                .map(|v| v.into_string().trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let mut display = match given(&settings.resolution) {
            None => crate::display::DEFAULT_RESOLUTION,
            Some(text) => text.parse().context("x-virtkit.display.resolution")?,
        };
        display.listen = given(&settings.listen)
            .map(|text| crate::display::parse_listen(&text))
            .transpose()
            .context("x-virtkit.display.listen")?;
        Ok(Some(Some(display)))
    }

    /// Resolve relative paths in `cdroms: [<path>…]` from the compose file's directory.
    /// Skip entries left blank after interpolation (e.g. `"${ISO:-}"`). An absent key
    /// inherits the bundle's list.
    fn cdroms(&self, base: &Path) -> Result<Option<Vec<PathBuf>>> {
        let Some(entries) = &self.cdroms else {
            return Ok(None);
        };
        let isos = entries
            .iter()
            .filter(|entry| !entry.trim().is_empty())
            .map(|entry| {
                if entry.starts_with('~') {
                    bail!(
                        "x-virtkit.cdroms cannot expand ~ in {entry:?}: use an absolute path or a \
                         path relative to the compose file"
                    );
                }
                absolute(&base.join(entry)).context("x-virtkit.cdroms")
            })
            .collect::<Result<Vec<_>>>()?;
        if isos.len() > 2 {
            bail!(
                "x-virtkit.cdroms lists {} ISO images: specify at most two",
                isos.len()
            );
        }
        Ok(Some(isos))
    }

    /// Parse `boot: disk|cdrom`. `None` means that the key is absent.
    fn boot(&self) -> Result<Option<crate::vmm::Boot>> {
        match self.boot.as_deref() {
            None => Ok(None),
            Some("disk") => Ok(Some(crate::vmm::Boot::Disk)),
            Some("cdrom") => Ok(Some(crate::vmm::Boot::Cdrom)),
            Some(other) => {
                bail!("x-virtkit.boot: expected \"disk\" or \"cdrom\", got {other:?}")
            }
        }
    }

    /// `persistent: true` keeps the bundle's machine across starts. Defaults to false
    /// and uses the same case folding as `nested`.
    fn persistent(&self) -> Result<bool> {
        if self.persistent.is_some() && self.machine.is_some() {
            bail!(
                "x-virtkit.machine is the former name of x-virtkit.persistent: keep only \
                 x-virtkit.persistent"
            );
        }
        let set = self.persistent.as_ref().or(self.machine.as_ref());
        match set.cloned().map(Scalar::into_string) {
            None => Ok(false),
            Some(s) => match s.to_ascii_lowercase().as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => bail!(
                    "x-virtkit.persistent (formerly x-virtkit.machine) must be true or false, \
                     not {s:?}"
                ),
            },
        }
    }

    /// `tap: {name, mac, ip, gw, dns}` → eth0 on that host tap (absent = switch only).
    fn tap(&self) -> Result<Option<crate::net::TapNet>> {
        let Some(t) = &self.tap else {
            return Ok(None);
        };
        let addr = |field: &str, s: &str| -> Result<std::net::Ipv4Addr> {
            s.parse()
                .with_context(|| format!("x-virtkit.tap.{field}: {s:?} is not an IPv4 address"))
        };
        let gw = t.gw.as_deref().map(|g| addr("gw", g)).transpose()?;
        let dns = t
            .dns
            .iter()
            .map(|d| addr("dns", d))
            .collect::<Result<Vec<_>>>()?;
        crate::net::TapNet::new(&t.name, t.mac.as_deref(), t.ip.as_deref(), gw, &dns)
            .map(Some)
            .context("x-virtkit.tap")
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BuildSpec {
    context: Option<PathBuf>,
    dockerfile: Option<OneOrMany>,
    target: Option<String>,
    args: Option<Env>,
    /// compose `additional_contexts`: `name: dir` map or `name=dir` list. Only directories
    /// are supported (not compose's `docker-image://` / `oci-layout://` / `service:` forms).
    additional_contexts: Option<Env>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(PathBuf),
    Many(Vec<PathBuf>),
}

/// compose environment/args: a `KEY: value` map or a `KEY=value` list; scalar
/// values (numbers, bools) stringify like compose does.
#[derive(Deserialize)]
#[serde(untagged)]
enum Env {
    Map(BTreeMap<String, Scalar>),
    List(Vec<String>),
}

impl Env {
    fn into_pairs(self) -> Vec<(String, String)> {
        match self {
            Env::Map(m) => m.into_iter().map(|(k, v)| (k, v.into_string())).collect(),
            Env::List(l) => l
                .into_iter()
                .map(|e| match e.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (e, String::new()),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Scalar {
    Str(String),
    Num(serde_json::Number),
    Bool(bool),
    Null,
}

impl Scalar {
    fn into_string(self) -> String {
        match self {
            Scalar::Str(s) => s,
            Scalar::Num(n) => n.to_string(),
            Scalar::Bool(b) => b.to_string(),
            // compose reads a null-valued key (`KEY:`) from the host environment;
            // a hermetic guest has no host env to inherit, so it maps to empty.
            Scalar::Null => String::new(),
        }
    }
}

/// compose command/entrypoint: an argv list, or a string split shell-words style.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Cmd {
    List(Vec<String>),
    Str(String),
}

impl Cmd {
    /// Build a Windows `CreateProcess` command line, preserving a string verbatim.
    pub fn windows_line(&self) -> String {
        match self {
            Cmd::Str(line) => line.clone(),
            Cmd::List(argv) => argv
                .iter()
                .map(|a| crate::winexec::quote_arg(a))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// Build a Linux argument vector, splitting strings into words as Docker does.
    pub fn into_argv(self) -> Result<Vec<String>> {
        match self {
            Cmd::List(v) => Ok(v),
            Cmd::Str(s) => shell_words(&s),
        }
    }
}

/// compose depends_on: a name list, or a map with per-dependency conditions:
/// `service_started` (the default, start ordering alone), `service_healthy` or
/// `service_completed_successfully`.
#[derive(Deserialize)]
#[serde(untagged)]
enum DependsOn {
    List(Vec<String>),
    Map(BTreeMap<String, DependsCondition>),
}

/// One `depends_on` map entry. `restart` (restart the dependent along with its dependency) is
/// accepted and ignored; `required: false` (start anyway when the dependency is missing) is
/// refused: a dependency that is declared is always started.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DependsCondition {
    condition: Option<String>,
    required: Option<bool>,
    #[serde(rename = "restart")]
    _restart: Option<serde::de::IgnoredAny>,
}

impl DependsOn {
    fn into_names(self) -> Vec<String> {
        match self {
            DependsOn::List(l) => l,
            DependsOn::Map(m) => m.into_keys().collect(),
        }
    }

    /// Dependencies and conditions waited on beyond start ordering.
    fn conditions(&self) -> Result<Vec<(String, Condition)>> {
        let DependsOn::Map(m) = self else {
            return Ok(Vec::new());
        };
        let mut waits = Vec::new();
        for (name, c) in m {
            if c.required == Some(false) {
                bail!("depends_on {name:?}: `required: false` is not supported");
            }
            match c.condition.as_deref() {
                None | Some("service_started") => {}
                Some("service_healthy") => waits.push((name.clone(), Condition::Healthy)),
                Some("service_completed_successfully") => {
                    waits.push((name.clone(), Condition::CompletedSuccessfully))
                }
                Some(other) => bail!("depends_on {name:?}: unknown condition {other:?}"),
            }
        }
        Ok(waits)
    }
}

/// A service's compose `healthcheck`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeHealthcheck {
    test: Option<Cmd>,
    interval: Option<String>,
    timeout: Option<String>,
    retries: Option<Scalar>,
    start_period: Option<String>,
    /// ignored: vk probes at `interval` throughout
    #[serde(rename = "start_interval")]
    _start_interval: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    disable: bool,
}

impl ComposeHealthcheck {
    /// The check, with Docker's defaults (30 s interval and timeout, 3 retries, no start
    /// period), which a zero value also stands for; `None` for a disabled one.
    fn into_check(self) -> Result<Option<HealthCheck>> {
        let test = match self.test {
            _ if self.disable => return Ok(None),
            None => bail!("needs a `test`"),
            Some(Cmd::Str(line)) => HealthTest::Shell(line),
            Some(Cmd::List(argv)) => match argv.split_first() {
                Some((kind, rest)) if kind == "CMD" && !rest.is_empty() => {
                    HealthTest::Exec(rest.to_vec())
                }
                Some((kind, [line])) if kind == "CMD-SHELL" => HealthTest::Shell(line.clone()),
                Some((kind, [])) if kind == "NONE" => return Ok(None),
                _ => bail!("`test` is [\"CMD\", …], [\"CMD-SHELL\", \"…\"] or [\"NONE\"]"),
            },
        };
        let duration = |value: Option<String>, default: u64| -> Result<Duration> {
            let value = value.map(|v| compose_duration(&v)).transpose()?;
            Ok(value
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(default)))
        };
        let retries = match self.retries.map(Scalar::into_string) {
            Some(r) => r
                .parse()
                .with_context(|| format!("retries {r:?}: not a count"))?,
            None => 0,
        };
        Ok(Some(HealthCheck {
            test,
            interval: duration(self.interval, 30)?,
            timeout: duration(self.timeout, 30)?,
            retries: if retries == 0 { 3 } else { retries },
            start_period: duration(self.start_period, 0)?,
        }))
    }
}

/// A compose duration: numbers with units, `1m30s`, `500ms`, `2h` (units `h`, `m`, `s`, `ms`,
/// `us` or `µs`, `ns`).
fn compose_duration(text: &str) -> Result<Duration> {
    let mut total = Duration::ZERO;
    let mut rest = text.trim();
    if rest.is_empty() {
        bail!("empty duration");
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .with_context(|| format!("duration {text:?}: a number without a unit"))?;
        let value: f64 = rest[..digits]
            .parse()
            .with_context(|| format!("duration {text:?}"))?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit] {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" => 1e-6,
            "ns" => 1e-9,
            other => bail!("duration {text:?}: unknown unit {other:?}"),
        };
        total = Duration::try_from_secs_f64(value * seconds)
            .ok()
            .and_then(|part| total.checked_add(part))
            .with_context(|| format!("duration {text:?}: out of range"))?;
        rest = &rest[unit..];
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    // Most tests need no interpolation: shadow `parse` with a no-vars variant so
    // the call sites stay two-arg. Tests exercising `${VAR}` call `super::parse`
    // with a real resolver.
    fn parse(yaml: &str, base: &Path) -> Result<Vec<Unit>> {
        super::parse(yaml, base, &|_| None, None)
    }

    // As `parse`: the builtin-less form, so only the tests that exercise `${VK_*}` name
    // a `Builtins`.
    fn interpolate(text: &str, resolve: &dyn Fn(&str) -> Option<String>) -> Result<String> {
        super::interpolate(text, resolve, None)
    }

    // Ordinary binds always produce a volume; optional-bind tests call the parser directly.
    fn parse_volume(spec: &str, base: &Path) -> Result<Volume> {
        Ok(super::parse_volume(spec, base)?.expect("a non-optional bind is never skipped"))
    }

    fn one(yaml: &str) -> Unit {
        parse(yaml, Path::new("/base")).unwrap().pop().unwrap()
    }

    /// A compose dir holding the bundle `win` (a `vm.json` and nothing else), removed when
    /// dropped.
    struct BundleDir(PathBuf);

    impl BundleDir {
        fn new(name: &str) -> BundleDir {
            let dir =
                std::env::temp_dir().join(format!("vk-compose-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("win")).unwrap();
            std::fs::write(dir.join("win").join(MANIFEST), "{}").unwrap();
            BundleDir(dir)
        }
    }

    impl Drop for BundleDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_image_path_to_a_bundle_is_a_windows_service_and_its_command_a_command_line() {
        let base = BundleDir::new("bundle");
        let units = parse(
            "services:\n  dc:\n    image: ./win\n    command: powershell -File C:\\vk\\dc.ps1\n\
             \x20 member:\n    image: ./win\n    command: [\"C:\\\\Program Files\\\\x.exe\", \"/q\"]\n\
             \x20 web:\n    image: nginx\n",
            &base.0,
        )
        .unwrap();
        let bundle = std::fs::canonicalize(base.0.join("win")).unwrap();
        let by = |name: &str| units.iter().find(|u| u.name == name).unwrap();
        let command_line = |name: &str| match &by(name).source {
            Source::Bundle { dir, command, .. } => {
                assert_eq!(*dir, bundle);
                assert_eq!(by(name).command, None);
                command.as_ref().map(Cmd::windows_line)
            }
            other => panic!("{name}: {other:?}"),
        };
        // The string form is the command line as written; backslashes are not escapes.
        assert_eq!(
            command_line("dc").as_deref(),
            Some(r"powershell -File C:\vk\dc.ps1")
        );
        assert_eq!(
            command_line("member").as_deref(),
            Some(r#""C:\Program Files\x.exe" /q"#)
        );
        assert!(matches!(&by("web").source, Source::Image(i) if i == "nginx"));
    }

    #[test]
    fn a_windows_service_takes_a_tap() {
        let base = BundleDir::new("bundle-tap");
        let units = parse(
            "services:\n  dc:\n    image: ./win\n    x-virtkit:\n      tap: { name: vktap0, \
             mac: '52:54:00:00:00:01', ip: 192.168.77.10/24, gw: 192.168.77.1, \
             dns: [192.168.77.1] }\n",
            &base.0,
        )
        .unwrap();
        assert!(matches!(units[0].source, Source::Bundle { .. }));
        let tap = units[0].tap.as_ref().unwrap();
        assert_eq!(tap.tap, "vktap0");
        assert_eq!(tap.mac, "52:54:00:00:00:01");
        assert!(tap.addr.is_some());
    }

    #[test]
    fn a_secret_is_a_read_only_file_bind_for_linux_and_a_copy_for_windows() {
        let base = BundleDir::new("secrets");
        std::fs::write(base.0.join("pw.txt"), "s3cret").unwrap();
        let units = parse(
            "secrets:\n  join:\n    file: ./pw.txt\n\
             services:\n  web:\n    image: nginx\n    secrets: [join]\n\
             \x20 dc:\n    image: ./win\n    secrets:\n      - source: join\n        target: join_password\n",
            &base.0,
        )
        .unwrap();
        let by = |name: &str| units.iter().find(|u| u.name == name).unwrap();
        let file = base.0.join("./pw.txt");
        let web = by("web");
        assert_eq!(
            web.secrets,
            vec![Secret {
                target: "join".into(),
                file: file.clone()
            }]
        );
        let bind = web
            .volumes
            .iter()
            .find(|v| v.guest == "/run/secrets/join")
            .unwrap();
        assert!(bind.read_only && bind.is_file);
        assert_eq!(bind.host, file);
        let dc = by("dc");
        assert_eq!(dc.secrets[0].target, "join_password");
        assert!(
            dc.volumes.is_empty(),
            "a Windows guest gets a copy, not a bind"
        );
    }

    #[test]
    fn a_secret_that_is_undeclared_missing_or_named_like_a_path_is_refused() {
        let base = BundleDir::new("secrets-refused");
        std::fs::write(base.0.join("pw.txt"), "s3cret").unwrap();
        std::fs::write(base.0.join("a,b"), "s3cret").unwrap();
        for (yaml, why) in [
            (
                "services:\n  web:\n    image: nginx\n    secrets: [nope]\n",
                "not declared",
            ),
            (
                "secrets:\n  s:\n    file: ./absent\nservices:\n  web:\n    image: nginx\n    secrets: [s]\n",
                "is not a file",
            ),
            (
                "secrets:\n  s:\n    environment: PW\nservices:\n  web:\n    image: nginx\n",
                "only a `file:` source",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: ../etc/x\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: NUL.txt\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: com1\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: x.\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: a b\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: \"a\\nb\"\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\n  t:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - s\n      - source: t\n        target: s\n",
                "two secrets have the target",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\n    environment: PW\nservices:\n  web:\n    image: nginx\n",
                "not both `file:` and `environment:`",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        mode: 0400\n",
                "`mode` is not supported",
            ),
            (
                "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    secrets:\n      - source: s\n        target: /etc/pw\n",
                "plain file name",
            ),
            (
                "secrets:\n  s:\n    file: ./a,b\nservices:\n  web:\n    image: nginx\n    secrets: [s]\n",
                "may not contain",
            ),
        ] {
            let err = parse(yaml, &base.0).unwrap_err();
            assert!(format!("{err:#}").contains(why), "{yaml}: {err:#}");
        }
        // The Windows path must stay under MAX_PATH: 229 characters is the longest target.
        let with_target = |len: usize| {
            parse(
                &format!(
                    "secrets:\n  s:\n    file: ./pw.txt\nservices:\n  web:\n    image: nginx\n    \
                     secrets:\n      - source: s\n        target: {}\n",
                    "a".repeat(len)
                ),
                &base.0,
            )
        };
        with_target(229).unwrap();
        assert!(format!("{:#}", with_target(230).unwrap_err()).contains("plain file name"));
    }

    #[test]
    fn a_long_syntax_secret_without_a_target_is_read_under_its_name() {
        let base = BundleDir::new("secrets-long");
        std::fs::write(base.0.join("pw.txt"), "s3cret").unwrap();
        let units = parse(
            "secrets:\n  join:\n    file: ./pw.txt\n\
             services:\n  web:\n    image: nginx\n    secrets:\n      - source: join\n",
            &base.0,
        )
        .unwrap();
        assert_eq!(units[0].secrets[0].target, "join");
        assert!(
            units[0]
                .volumes
                .iter()
                .any(|v| v.guest == "/run/secrets/join")
        );
    }

    #[test]
    fn a_single_file_bind_whose_name_would_break_the_cmdline_is_refused() {
        let base = BundleDir::new("filebind-name");
        std::fs::write(base.0.join("a b"), "").unwrap();
        std::fs::write(base.0.join("ok"), "").unwrap();
        for spec in ["./a b:/etc/x", "./ok:/etc/a,b"] {
            let err = parse_volume(spec, &base.0).unwrap_err().to_string();
            assert!(err.contains("may not contain"), "{spec}: {err}");
        }
        parse_volume("./ok:/etc/x", &base.0).unwrap();
    }

    #[test]
    fn a_machine_service_is_parsed_with_its_devices_and_tap() {
        let base = BundleDir::new("machine");
        let unit = parse(
            "services:\n  haos:\n    image: ./win\n    depends_on: [db]\n    healthcheck:\n\
             \x20     test: [CMD, 'true']\n    x-virtkit:\n      persistent: true\n      mem: 4G\n\
             \x20     cpus: 2\n      reclaim: auto\n      usb: ['10c4:ea60']\n\
             \x20     tap: { name: vknas0, mac: '02:76:6b:00:00:01' }\n\
             \x20 db:\n    image: ./win\n",
            &base.0,
        )
        .unwrap()
        .into_iter()
        .find(|u| u.name == "haos")
        .unwrap();
        assert!(matches!(
            unit.source,
            Source::Bundle {
                machine: true,
                command: None,
                ..
            }
        ));
        assert_eq!((unit.cpus, unit.mem.as_deref()), (Some(2), Some("4G")));
        assert_eq!(unit.usb, ["10c4:ea60"]);
        assert_eq!(unit.tap.unwrap().tap, "vknas0");
        assert!(unit.reclaim.is_some() && unit.healthcheck.is_some());
        // Existing compose files can still use `machine` for `persistent`.
        let unit = parse(
            "services:\n  dc:\n    image: ./win\n    x-virtkit: { machine: true }\n",
            &base.0,
        )
        .unwrap();
        assert!(unit[0].source.is_machine());
        // A bundle service is a new machine at each start unless it says otherwise.
        let unit = parse("services:\n  dc:\n    image: ./win\n", &base.0).unwrap();
        assert!(matches!(
            unit[0].source,
            Source::Bundle { machine: false, .. }
        ));
    }

    #[test]
    fn a_bundle_service_takes_a_display() {
        use crate::display::{DEFAULT_RESOLUTION, Display};
        let base = BundleDir::new("display");
        let display = |value: &str| {
            let yaml = format!("services:\n  m:\n    image: ./win\n    x-virtkit: {{ {value} }}\n");
            parse(&yaml, &base.0)
                .map(|units| units[0].display)
                .map_err(|e| format!("{e:#}"))
        };
        let full_hd = Display {
            width: 1920,
            height: 1080,
            listen: None,
        };
        let at = |addr: &str| {
            Some(Some(Display {
                listen: Some(addr.parse().unwrap()),
                ..DEFAULT_RESOLUTION
            }))
        };
        for (value, want) in [
            ("persistent: true", None),
            ("display: true", Some(Some(DEFAULT_RESOLUTION))),
            ("display: 'True'", Some(Some(DEFAULT_RESOLUTION))),
            ("display: false", Some(None)),
            ("display: {}", Some(Some(DEFAULT_RESOLUTION))),
            (
                "display: { resolution: '' }",
                Some(Some(DEFAULT_RESOLUTION)),
            ),
            ("display: { resolution: 1920x1080 }", Some(Some(full_hd))),
            ("display: { listen: 5901 }", at("127.0.0.1:5901")),
            ("display: { listen: '0.0.0.0:5901' }", at("0.0.0.0:5901")),
            ("display: { listen: '[::1]:5901' }", at("[::1]:5901")),
            ("display: { listen: '' }", Some(Some(DEFAULT_RESOLUTION))),
        ] {
            assert_eq!(display(value).unwrap(), want, "{value}");
        }
        for (value, why) in [
            ("display: 1920x1080", "use true, false or a mapping"),
            ("display: [1920x1080]", "use true, false or a mapping"),
            ("display: { size: 1920x1080 }", "unknown field `size`"),
            ("display: { resolution: 1920 }", "WIDTHxHEIGHT"),
            ("display: { resolution: 320x200 }", "a width from 640"),
            ("display: { listen: 0 }", "use a port from 1 to 65535"),
            ("display: { listen: 70000 }", "use a port from 1 to 65535"),
            (
                "display: { listen: 10.0.0.5 }",
                "use a port from 1 to 65535",
            ),
        ] {
            let err = display(value).unwrap_err();
            assert!(err.contains("x-virtkit.display"), "{value}: {err}");
            assert!(err.contains(why), "{value}: {err}");
        }
        // Only bundle services accept `display`, even when set to false.
        for source in ["image: nginx", "build: ."] {
            let yaml =
                format!("services:\n  m:\n    {source}\n    x-virtkit: {{ display: false }}\n");
            let err = format!("{:#}", parse(&yaml, &base.0).unwrap_err());
            assert!(err.contains("x-virtkit.display"), "{source}: {err}");
        }
    }

    #[test]
    fn a_machine_takes_cd_images_and_what_to_boot() {
        use crate::vmm::Boot;
        let base = BundleDir::new("cdroms");
        let dir = std::fs::canonicalize(&base.0).unwrap();
        let with = |source: &str, settings: &str| {
            let yaml = format!("services:\n  m:\n    {source}\n    x-virtkit: {{ {settings} }}\n");
            parse(&yaml, &base.0)
                .map(|units| (units[0].cdroms.clone(), units[0].boot))
                .map_err(|e| format!("{e:#}"))
        };
        let machine = |settings: &str| with("image: ./win", &format!("persistent: true{settings}"));
        assert_eq!(machine("").unwrap(), (None, None));
        assert_eq!(machine(", cdroms: []").unwrap(), (Some(vec![]), None));
        // Spaces are part of a file name.
        assert_eq!(
            machine(", cdroms: ['a.iso ']").unwrap().0,
            Some(vec![dir.join("a.iso ")])
        );
        // Resolve relative paths beside the compose file and skip empty entries.
        assert_eq!(
            machine(&format!(
                ", cdroms: [./a.iso, '', '{}'], boot: cdrom",
                dir.join("isos/b.iso").display()
            ))
            .unwrap(),
            (
                Some(vec![dir.join("a.iso"), dir.join("isos/b.iso")]),
                Some(Boot::Cdrom)
            )
        );
        assert_eq!(machine(", boot: disk").unwrap(), (None, Some(Boot::Disk)));
        for (settings, why) in [
            (", cdroms: [a, b, c]", "lists 3 ISO images"),
            (", cdroms: ['~/a.iso']", "cannot expand ~"),
            (", boot: cd", "expected \"disk\" or \"cdrom\""),
        ] {
            let err = machine(settings).unwrap_err();
            assert!(err.contains(why), "{settings}: {err}");
        }
        // Only persistent bundle services accept CD settings.
        for source in ["image: ./win", "image: nginx", "build: ."] {
            for key in ["cdroms: [./a.iso]", "boot: cdrom"] {
                let err = with(source, key).unwrap_err();
                assert!(
                    err.contains("set `x-virtkit.persistent: true`"),
                    "{source}, {key}: {err}"
                );
            }
        }
    }

    #[test]
    fn a_machine_takes_nothing_to_provision_and_only_a_bundle_is_a_machine() {
        let base = BundleDir::new("machine-refused");
        std::fs::write(base.0.join("pw"), "x").unwrap();
        for (key, yaml) in [
            ("command", "    command: setup.cmd\n"),
            ("environment", "    environment: { A: b }\n"),
            ("env_file", "    env_file: ./pw\n"),
            ("secrets", "    secrets: [pw]\n"),
            ("volumes", "    volumes: [\"./x:/x\"]\n"),
            ("entrypoint", "    entrypoint: [x]\n"),
            ("user", "    user: x\n"),
        ] {
            let err = parse(
                &format!(
                    "services:\n  m:\n    image: ./win\n    x-virtkit: {{ persistent: true }}\n\
                     {yaml}secrets:\n  pw:\n    file: ./pw\n"
                ),
                &base.0,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains(key), "{key}: {err:#}");
        }
        for (key, marker) in [
            ("x-virtkit.nics", "persistent: true, nics: 2"),
            ("x-virtkit.nested", "persistent: true, nested: true"),
            ("x-virtkit.smbios", "persistent: true, smbios: true"),
            (
                "x-virtkit.persist_root",
                "persistent: true, persist_root: true",
            ),
            // Only a machine takes it.
            ("x-virtkit.reclaim", "persistent: false, reclaim: auto"),
        ] {
            let err = parse(
                &format!("services:\n  m:\n    image: ./win\n    x-virtkit: {{ {marker} }}\n"),
                &base.0,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains(key), "{key}: {err:#}");
        }
        for name in ["persistent", "machine"] {
            let err = parse(
                &format!("services:\n  m:\n    image: alpine\n    x-virtkit: {{ {name}: true }}\n"),
                &base.0,
            )
            .unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains("requires a bundle directory"), "{err}");
            assert!(err.contains(&format!("x-virtkit.{name}")), "{err}");
        }
        // An invalid value is refused under either name, and so is a service that sets both.
        for (settings, want) in [
            ("persistent: yes", "must be true or false"),
            ("machine: yes", "formerly x-virtkit.machine"),
            (
                "machine: true, persistent: false",
                "keep only x-virtkit.persistent",
            ),
            (
                "machine: true, persistent: true",
                "keep only x-virtkit.persistent",
            ),
        ] {
            let err = parse(
                &format!("services:\n  m:\n    image: ./win\n    x-virtkit: {{ {settings} }}\n"),
                &base.0,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains(want), "{settings}: {err:#}");
        }
    }

    #[test]
    fn an_image_path_without_a_bundle_or_a_bundle_with_linux_keys_is_refused() {
        let base = BundleDir::new("bundle-refused");
        let err = parse("services:\n  dc:\n    image: ./nothing\n", &base.0).unwrap_err();
        assert!(format!("{err:#}").contains("holds no vm.json"), "{err:#}");
        for (key, yaml) in [
            ("volumes", "    volumes: [\"./x:/x\"]\n"),
            ("entrypoint", "    entrypoint: [\"x\"]\n"),
            ("user", "    user: admin\n"),
            ("x-virtkit.init", "    x-virtkit:\n      init: image\n"),
            ("x-virtkit.kernel", "    x-virtkit:\n      kernel: image\n"),
            (
                "x-virtkit.kernel_args",
                "    x-virtkit:\n      kernel_args: [quiet]\n",
            ),
            ("x-virtkit.reclaim", "    x-virtkit:\n      reclaim: auto\n"),
            ("x-virtkit.dax", "    x-virtkit:\n      dax: off\n"),
            ("x-virtkit.nested", "    x-virtkit:\n      nested: true\n"),
            ("x-virtkit.smbios", "    x-virtkit:\n      smbios: true\n"),
            ("x-virtkit.nics", "    x-virtkit:\n      nics: 2\n"),
            (
                "x-virtkit.persist_root",
                "    x-virtkit:\n      persist_root: true\n",
            ),
            (
                "x-virtkit.login_env",
                "    x-virtkit:\n      login_env: all\n",
            ),
            ("x-virtkit.login_env", "    x-virtkit: { login_env: [] }\n"),
        ] {
            let err = parse(
                &format!("services:\n  dc:\n    image: ./win\n{yaml}"),
                &base.0,
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains(key), "{key}: {err:#}");
        }
    }

    #[test]
    fn a_healthcheck_and_the_conditions_waiting_on_it_are_read() {
        let units = parse(
            "services:\n  dc:\n    image: x\n    healthcheck:\n      test: [\"CMD\", \"check\", \"-q\"]\n\
             \x20     interval: 1m30s\n      timeout: 500ms\n      retries: 5\n      start_period: 2m\n\
             \x20 seed:\n    image: x\n    depends_on:\n      dc:\n        condition: service_healthy\n\
             \x20 member:\n    image: x\n    healthcheck:\n      test: nc -z dc 389\n\
             \x20   depends_on:\n      dc:\n        condition: service_started\n\
             \x20     seed:\n        condition: service_completed_successfully\n",
            Path::new("/base"),
        )
        .unwrap();
        let by = |name: &str| units.iter().find(|u| u.name == name).unwrap();
        let dc = by("dc").healthcheck.clone().unwrap();
        assert_eq!(dc.test, HealthTest::Exec(vec!["check".into(), "-q".into()]));
        assert_eq!(dc.interval, std::time::Duration::from_secs(90));
        assert_eq!(dc.timeout, std::time::Duration::from_millis(500));
        assert_eq!((dc.retries, dc.start_period.as_secs()), (5, 120));
        assert_eq!(
            by("seed").wait_for,
            vec![("dc".to_string(), Condition::Healthy)]
        );
        let member = by("member");
        assert_eq!(
            member.healthcheck.as_ref().unwrap().test,
            HealthTest::Shell("nc -z dc 389".into())
        );
        // Docker's defaults.
        assert_eq!(
            member.healthcheck.as_ref().unwrap().interval,
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            member.wait_for,
            vec![("seed".to_string(), Condition::CompletedSuccessfully)]
        );
        let mut deps = member.depends_on.clone();
        deps.sort();
        assert_eq!(deps, ["dc", "seed"]);
    }

    #[test]
    fn waiting_for_health_needs_a_healthcheck_and_a_disabled_one_is_none() {
        let err = parse(
            "services:\n  dc:\n    image: x\n  seed:\n    image: x\n    depends_on:\n\
             \x20     dc:\n        condition: service_healthy\n",
            Path::new("/base"),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("declares no healthcheck"),
            "{err:#}"
        );
        let u = one(
            "services:\n  dc:\n    image: x\n    healthcheck:\n      test: [\"CMD\", \"x\"]\n\
             \x20     disable: true\n",
        );
        assert!(u.healthcheck.is_none());
        let u = one("services:\n  dc:\n    image: x\n    healthcheck:\n      test: [\"NONE\"]\n");
        assert!(u.healthcheck.is_none());
    }

    #[test]
    fn durations_take_docker_units_and_refuse_what_overflows() {
        let ms = |text| compose_duration(text).unwrap().as_nanos();
        assert_eq!(ms("1h2m3s"), 3_723_000_000_000);
        assert_eq!(ms("1.5s"), 1_500_000_000);
        assert_eq!(
            (ms("7ms"), ms("7us"), ms("7µs"), ms("7ns")),
            (7_000_000, 7_000, 7_000, 7)
        );
        for bad in ["5", "5x", "", "m", "1e400h", "9999999999999999999h"] {
            assert!(compose_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn zero_values_and_ignored_keys_mean_dockers_defaults() {
        let u = one(
            "services:\n  dc:\n    image: x\n    healthcheck:\n      test: [\"CMD\", \"x\"]\n\
             \x20     interval: 0s\n      timeout: 0s\n      retries: 0\n      start_interval: 1s\n",
        );
        let check = u.healthcheck.unwrap();
        assert_eq!(check.interval, Duration::from_secs(30));
        assert_eq!(check.timeout, Duration::from_secs(30));
        assert_eq!((check.retries, check.start_period), (3, Duration::ZERO));
    }

    #[test]
    fn depends_on_ignores_restart_and_refuses_an_optional_dependency() {
        let file = |extra: &str| {
            format!(
                "services:\n  a:\n    image: x\n    depends_on:\n      b:\n        \
                 condition: service_started\n        {extra}\n  b:\n    image: y\n"
            )
        };
        for ok in ["restart: true", "required: true"] {
            assert!(parse(&file(ok), Path::new("/b")).is_ok(), "{ok}");
        }
        let err = parse(&file("required: false"), Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("not supported"), "{err:#}");
    }

    #[test]
    fn environment_values_keep_their_spelling() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      UMASK: 0022\n\
             \x20     BIG: 1_000\n      ON: yes\n      OFF: off\n      HEX: 0x1F\n\
             \x20     HALF: 0.5\n      ZERO: 0\n      ANCHORED: &n 007\n      ALIAS: *n\n",
        );
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!(env["UMASK"], "0022");
        assert_eq!(env["BIG"], "1_000");
        assert_eq!(env["ON"], "yes");
        assert_eq!(env["OFF"], "off");
        assert_eq!(env["HEX"], "31");
        assert_eq!(env["HALF"], "0.5");
        assert_eq!(env["ZERO"], "0");
        assert_eq!(env["ANCHORED"], "007");
        assert_eq!(env["ALIAS"], "007");
    }

    #[test]
    fn environment_values_keep_what_yaml_1_2_cannot_hold() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      LEAD: 00.5\n\
             \x20     BIG: 18446744073709551616\n      LOW: -9223372036854775809\n\
             \x20     INF: .inf\n      NINF: -.inf\n      NAN: .nan\n      BIN: !!binary aGk=\n",
        );
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!(env["LEAD"], "00.5");
        assert_eq!(env["BIG"], "18446744073709551616");
        assert_eq!(env["LOW"], "-9223372036854775809");
        assert_eq!(env["INF"], ".inf");
        assert_eq!(env["NINF"], "-.inf");
        assert_eq!(env["NAN"], ".nan");
        assert_eq!(env["BIN"], "aGk=");
    }

    #[test]
    fn uppercase_radix_prefixes_are_strings() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      HEX: 0XFF\n\
             \x20     OCT: 0O17\n      BIN: 0B101\n      ANCHORED: &h 0XfF\n      ALIAS: *h\n",
        );
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!(env["HEX"], "0XFF");
        assert_eq!(env["OCT"], "0O17");
        assert_eq!(env["BIN"], "0B101");
        assert_eq!(env["ANCHORED"], "0XfF");
        assert_eq!(env["ALIAS"], "0XfF");
    }

    #[test]
    fn keys_beyond_64_bits_keep_their_spelling() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      0x10000000000000001: hex\n\
             \x20     18446744073709551616: big\n      -9223372036854775809: low\n",
        );
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!(env["0x10000000000000001"], "hex");
        assert_eq!(env["18446744073709551616"], "big");
        assert_eq!(env["-9223372036854775809"], "low");
        let names = |yaml: &str| match yaml_node(yaml).unwrap() {
            YamlNode::Map(entries) => entries.into_iter().map(|(k, _)| k.0).collect::<Vec<_>>(),
            _ => panic!("not a mapping"),
        };
        assert_eq!(
            names("0X10000000000000000: a\n0x10000000000000000: b\n"),
            ["0X10000000000000000", "0x10000000000000000"]
        );
    }

    #[test]
    fn booleans_are_only_the_yaml_1_2_spellings() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      T: True\n      F: FALSE\n\
             \x20     ODD: tRuE\n      ANCHORED: &b fAlse\n      ALIAS: *b\n",
        );
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!(env["T"], "true");
        assert_eq!(env["F"], "false");
        assert_eq!(env["ODD"], "tRuE");
        assert_eq!(env["ANCHORED"], "fAlse");
        assert_eq!(env["ALIAS"], "fAlse");
    }

    #[test]
    fn aliased_numbers_keep_their_spelling_in_a_sequence() {
        let u = one("services:\n  a:\n    image: x\n    command: [&n 08, *n]\n");
        assert_eq!(u.command, Some(vec!["08".to_string(), "08".to_string()]));
    }

    #[test]
    fn merge_keys_expand() {
        let u = one(
            "services:\n  a:\n    image: x\n    environment:\n      <<: &base { A: 1, B: 02 }\n\
             \x20     B: 3\n",
        );
        assert_eq!(
            u.environment,
            [
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "3".to_string())
            ]
        );
        let u = one("services:\n  a:\n    image: x\n    environment:\n\
             \x20     <<: [&a { A: 1 }, &b { B: 2, Z: 007 }]\n      C: 3\n");
        let env: BTreeMap<_, _> = u.environment.into_iter().collect();
        assert_eq!((&*env["A"], &*env["B"], &*env["C"]), ("1", "2", "3"));
        assert_eq!(env["Z"], "007");
    }

    #[test]
    fn duplicate_keys_are_refused_with_their_line() {
        for yaml in [
            "services:\n  a:\n    image: x\n  a:\n    image: y\n",
            "services:\n  a:\n    environment:\n      A: 1\n      A: 2\n    image: x\n",
        ] {
            let err = format!("{:#}", parse(yaml, Path::new("/base")).unwrap_err());
            assert!(err.contains("duplicate mapping key"), "{err}");
            assert!(err.contains("at line "), "{err}");
            assert!(!err.contains("DuplicateKeyPolicy"), "{err}");
        }
    }

    #[test]
    fn unreadable_documents_are_refused() {
        for (yaml, want) in [
            (
                "services:\n  a:\n    image: x\n---\nservices: {}\n",
                "multiple YAML documents",
            ),
            (
                "services:\n  a:\n    image: x\n    command: !reset []\n",
                "unsupported tag `!reset`",
            ),
            ("services:\n  1:\n    image: x\n", "expected a string key"),
            (
                "services:\n  a:\n    image: x\n    environment:\n      true: x\n",
                "expected a string key",
            ),
            ("- a\n", "a compose file is a mapping"),
            ("", "no services declared"),
        ] {
            let err = format!("{:#}", parse(yaml, Path::new("/base")).unwrap_err());
            assert!(err.contains(want), "{yaml:?}: {err}");
            assert!(!err.contains("from_multiple"), "{err}");
        }
    }

    #[test]
    fn integer_shaped_is_an_integer_literal() {
        for text in ["12", "-12", "+0"] {
            assert!(integer_shaped(text), "{text}");
        }
        for text in ["", "-", "1.5", "1e3", "-.inf", "0x1F"] {
            assert!(!integer_shaped(text), "{text}");
        }
    }

    #[test]
    fn image_service_with_overrides() {
        let u = one(
            "services:\n  redis:\n    image: redis:7\n    environment:\n      PORT: 6380\n\
             \x20     FLAG: true\n    command: redis-server --port 6380\n    user: redis\n",
        );
        assert!(matches!(&u.source, Source::Image(i) if i == "redis:7"));
        assert_eq!(u.hostname, "redis");
        assert_eq!(
            u.environment,
            [
                ("FLAG".to_string(), "true".to_string()),
                ("PORT".to_string(), "6380".to_string())
            ]
        );
        assert_eq!(
            u.command.as_deref().unwrap(),
            ["redis-server", "--port", "6380"]
        );
        assert_eq!(u.user.as_deref(), Some("redis"));
    }

    #[test]
    fn map_service_settles_persist_overlay_backing() {
        let u = one(
            "services:\n  db:\n    image: pg\n    volumes:\n      - ./data:/var/lib/pgsql:overlay,persist\n",
        );
        let vol = &u.volumes[0];
        assert!(vol.overlay && vol.persist);
        // Under a per-service subdir, named by the guest slug plus a disambiguating hash. With
        // no durable anchor it falls back to the compose file's `.virtkit/`.
        let backing = vol.persist_backing.as_deref().unwrap();
        assert_eq!(
            backing,
            persist_backing_path(Path::new("/base/.virtkit"), "db", "/var/lib/pgsql")
        );
        assert_eq!(
            backing.parent(),
            Some(Path::new("/base/.virtkit/overlays/db"))
        );
        let name = backing.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with("var-lib-pgsql-") && name.ends_with(".qcow2"),
            "{name}"
        );
        // A plain (tmpfs) overlay gets no backing.
        let u = one(
            "services:\n  db:\n    image: pg\n    volumes:\n      - ./data:/var/lib/pgsql:overlay\n",
        );
        assert_eq!(u.volumes[0].persist_backing, None);
    }

    #[test]
    fn x_virtkit_persist_root_settles_the_root_backing() {
        let u = one("services:\n  db:\n    image: pg\n    x-virtkit:\n      persist_root: true\n");
        assert_eq!(
            u.persist_root_backing.as_deref(),
            Some(Path::new("/base/.virtkit/roots/db.qcow2"))
        );
        // Off by default, and an explicit `false` is the same as absent.
        let u = one("services:\n  db:\n    image: pg\n");
        assert!(u.persist_root_backing.is_none());
        let u = one("services:\n  db:\n    image: pg\n    x-virtkit:\n      persist_root: false\n");
        assert!(u.persist_root_backing.is_none());
        // Anything but true/false is rejected, naming the key (`yes` is not a YAML 1.2 bool).
        let err = parse(
            "services:\n  db:\n    image: pg\n    x-virtkit:\n      persist_root: yes\n",
            Path::new("/base"),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("x-virtkit.persist_root"),
            "{err:#}"
        );
    }

    /// The stop → later start path: the same image keeps the very same root file (its writes
    /// with it), a changed image resets it, and the root carries a journal even though the
    /// build stage it came from had none — so a killed guest leaves a recoverable filesystem.
    #[test]
    fn ensure_persist_root_reuses_until_the_image_changes() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vk-persist-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A journal-less raw ext4 stands in for a build stage's image.
        let image = dir.join("image.ext4");
        crate::ext4::build_empty(&image, 8192).unwrap();
        let backing = dir.join("roots").join("svc.qcow2");

        assert_eq!(
            ensure_persist_root(&backing, &image, "image-v1").unwrap(),
            backing
        );
        let flat = dir.join("flat.raw");
        crate::qcow2::flatten_to_raw(&backing, &flat, &crate::qcow2::ChunkDirs::default()).unwrap();
        assert_eq!(crate::ext4::has_journal(&flat), Some(true));

        // Stand-in for the guest's writes: bytes that must survive a same-image restart.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&backing)
            .unwrap()
            .write_all(b"guest-writes")
            .unwrap();
        ensure_persist_root(&backing, &image, "image-v1").unwrap();
        assert!(std::fs::read(&backing).unwrap().ends_with(b"guest-writes"));

        // A new image discards the old root and materializes a fresh one.
        ensure_persist_root(&backing, &image, "image-v2").unwrap();
        assert!(!std::fs::read(&backing).unwrap().ends_with(b"guest-writes"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The overlay-upper counterpart of the root test: the same image + unchanged lower tree keeps
    /// the very same upper (and its writes), while a change to either the base image or the lower
    /// tree resets it — a stale upper's whiteouts no longer match the layer beneath.
    #[test]
    fn ensure_persist_overlay_backing_resets_on_image_or_lower_change() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vk-persist-ov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lower = dir.join("lower");
        std::fs::create_dir_all(&lower).unwrap();
        std::fs::write(lower.join("f"), b"lower-v1").unwrap();
        let backing = dir.join("overlays").join("svc").join("x.qcow2");
        let vol = Volume {
            host: lower.clone(),
            guest: "/x".to_string(),
            read_only: true,
            overlay: true,
            persist: true,
            immutable: false,
            is_file: false,
            disk: false,
            socket: false,
            disk_size_mib: Some(32),
            persist_backing: Some(backing.clone()),
            named: None,
        };
        // A marker appended to the qcow2 stands in for the guest's overlay writes; a reset
        // recreates the file, so the marker survives reuse and disappears on reset.
        let mark = || {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&backing)
                .unwrap()
                .write_all(b"upper-writes")
                .unwrap()
        };
        let kept = || std::fs::read(&backing).unwrap().ends_with(b"upper-writes");

        assert_eq!(
            ensure_persist_overlay_backing(&vol, "img-v1").unwrap(),
            backing
        );
        assert!(sentinel_path(&backing).exists());
        mark();
        // Same image, same lower tree: reused untouched.
        ensure_persist_overlay_backing(&vol, "img-v1").unwrap();
        assert!(kept());

        // The lower tree changes: the upper is reset.
        std::fs::write(lower.join("f"), b"lower-v2-longer").unwrap();
        ensure_persist_overlay_backing(&vol, "img-v1").unwrap();
        assert!(!kept());
        mark();

        // The base image changes: the upper is reset.
        ensure_persist_overlay_backing(&vol, "img-v2").unwrap();
        assert!(!kept());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `fingerprint_tree` is stable for an unchanged tree and moves for any metadata change it
    /// tracks — size, mode, symlink target — and does not panic on an unreadable root.
    #[test]
    fn fingerprint_tree_tracks_metadata() {
        use std::os::unix::fs::PermissionsExt;
        let fp = |root: &Path| -> String {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            fingerprint_tree(root, &mut h);
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        };
        let dir = std::env::temp_dir().join(format!("vk-fp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("d")).unwrap();
        std::fs::write(tree.join("d").join("f"), b"x").unwrap();
        std::os::unix::fs::symlink("target", tree.join("l")).unwrap();
        let base = fp(&tree);
        assert_eq!(fp(&tree), base, "stable for an unchanged tree");

        // A size change moves the key; restoring the size restores it as a fresh baseline.
        std::fs::write(tree.join("d").join("f"), b"xy").unwrap();
        assert_ne!(fp(&tree), base);
        std::fs::write(tree.join("d").join("f"), b"x").unwrap();
        let restored = fp(&tree);

        // A mode change moves the key (chmod touches ctime, not mtime, so this isolates mode).
        std::fs::set_permissions(
            tree.join("d").join("f"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_ne!(fp(&tree), restored);

        // A symlink retarget moves the key.
        let sized = fp(&tree);
        std::fs::remove_file(tree.join("l")).unwrap();
        std::os::unix::fs::symlink("elsewhere", tree.join("l")).unwrap();
        assert_ne!(fp(&tree), sized);

        // A missing root is folded in (readdir error) rather than panicking, and reads distinctly
        // from an existing empty directory.
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert_ne!(fp(&dir.join("nope")), fp(&empty));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_service_paths_anchor_on_the_compose_dir() {
        // shorthand: build: <dir>
        let u = one("services:\n  app:\n    build: ./app\n");
        match &u.source {
            Source::Build {
                dockerfiles,
                context,
                target,
                ..
            } => {
                assert_eq!(context, &PathBuf::from("/base/./app"));
                assert_eq!(dockerfiles, &[PathBuf::from("/base/./app/Dockerfile")]);
                assert!(target.is_none());
            }
            _ => panic!("expected a build source"),
        }
        // mapping form with the vk list extension + target + args
        let u = one(
            "services:\n  app:\n    build:\n      context: .\n      dockerfile:\n\
             \x20       - base.Dockerfile\n        - app.Dockerfile\n      target: app\n\
             \x20     args:\n        ver: 9\n",
        );
        match &u.source {
            Source::Build {
                dockerfiles,
                target,
                args,
                ..
            } => {
                assert_eq!(dockerfiles.len(), 2);
                assert_eq!(dockerfiles[1], PathBuf::from("/base/./app.Dockerfile"));
                assert_eq!(target.as_deref(), Some("app"));
                assert_eq!(args, &[("ver".to_string(), "9".to_string())]);
            }
            _ => panic!("expected a build source"),
        }
    }

    #[test]
    fn additional_contexts_parse_in_both_forms_and_anchor_on_the_compose_dir() {
        let contexts_of = |yaml: &str| match &one(yaml).source {
            Source::Build { build_contexts, .. } => build_contexts.clone(),
            _ => panic!("expected a build source"),
        };
        // map form (`name: dir`), the compose spelling
        assert_eq!(
            contexts_of(
                "services:\n  app:\n    build:\n      context: docker/dev\n\
                 \x20     additional_contexts:\n        shared: shared\n"
            ),
            vec![("shared".to_string(), PathBuf::from("/base/shared"))]
        );
        // list form (`name=dir`), like build args
        assert_eq!(
            contexts_of(
                "services:\n  app:\n    build:\n      context: .\n\
                 \x20     additional_contexts:\n        - shared=shared\n        - tools=ci/tools\n"
            ),
            vec![
                ("shared".to_string(), PathBuf::from("/base/shared")),
                ("tools".to_string(), PathBuf::from("/base/ci/tools")),
            ]
        );
        // absent = none
        assert!(contexts_of("services:\n  app:\n    build: .\n").is_empty());
        // compose's remote forms are refused rather than taken for a relative directory
        for value in [
            "docker-image://alpine",
            "oci-layout:///l",
            "service:other",
            "target:other",
        ] {
            let err = parse(
                &format!(
                    "services:\n  app:\n    build:\n      context: .\n\
                     \x20     additional_contexts:\n        x: {value}\n"
                ),
                Path::new("/base"),
            )
            .unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("only a directory is supported"), "{msg}");
        }
        // A half-written entry names no directory, or nothing at all — both would otherwise
        // register a context that no `COPY --from=` could ever reach.
        for (entry, want) in [
            ("        x:\n", "empty directory"),
            ("        - shared\n", "empty directory"),
            ("        - =shared\n", "needs a name"),
            ("        - x=a\n        - x=b\n", "declared more than once"),
        ] {
            let err = parse(
                &format!(
                    "services:\n  app:\n    build:\n      context: .\n\
                     \x20     additional_contexts:\n{entry}"
                ),
                Path::new("/base"),
            )
            .unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains(want), "{entry:?} -> {msg}");
        }
    }

    #[test]
    fn unsupported_keys_error_naming_the_key() {
        let err = parse(
            "services:\n  web:\n    image: x\n    restart: always\n",
            Path::new("/b"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("restart"), "{err:#}");
        let err = parse(
            "services:\n  web:\n    build:\n      context: .\n      cache_from: [a]\n",
            Path::new("/b"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("cache_from"), "{err:#}");
    }

    #[test]
    fn source_is_image_xor_build() {
        let both = "services:\n  x:\n    image: a\n    build: .\n";
        assert!(parse(both, Path::new("/b")).is_err());
        let neither = "services:\n  x:\n    user: root\n";
        assert!(parse(neither, Path::new("/b")).is_err());
    }

    #[test]
    fn env_file_is_read_under_the_environment_that_overrides_it() {
        let dir = std::env::temp_dir().join(format!("vk-compose-envfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TmpDir(dir.clone());
        std::fs::write(
            dir.join("base.env"),
            "# a comment\nPYTHONPATH=/workdir/src\nMODE=file\nTIER=base\nDUP=first\nDUP=second\n\
             export QUOTED='keep $LITERAL'\n",
        )
        .unwrap();
        // CRLF, because a file written on the other kind of machine still has to parse.
        std::fs::write(dir.join("over.env"), "MODE=later-file\r\nTIER=over\r\n").unwrap();

        let read = |yaml: &str| {
            let mut u = super::parse(yaml, &dir, &|_| None, None)
                .unwrap()
                .pop()
                .unwrap();
            super::resolve_env_files(&mut u).unwrap();
            u.environment
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let env = read(
            "services:\n  dev:\n    image: x\n    env_file:\n      - base.env\n\
             \x20     - over.env\n      - path: absent.env\n        required: false\n\
             \x20   environment:\n      MODE: from-environment\n",
        );
        assert_eq!(env["PYTHONPATH"], "/workdir/src");
        // `environment:` beats every file …
        assert_eq!(env["MODE"], "from-environment");
        // … and among the files alone, the later one wins.
        assert_eq!(env["TIER"], "over");
        // A name repeated inside one file: the last line wins, as in a shell.
        assert_eq!(env["DUP"], "second");
        // Values are taken as written: one quote pair off, no expansion.
        assert_eq!(env["QUOTED"], "keep $LITERAL");

        // The single-string form reads that one file, and `required: true` spelled out is
        // the default rather than a different mode.
        assert_eq!(
            read("services:\n  dev:\n    image: x\n    env_file: base.env\n")["TIER"],
            "base"
        );
        assert_eq!(
            read(
                "services:\n  dev:\n    image: x\n    env_file:\n      - path: base.env\n\
                 \x20       required: true\n"
            )["TIER"],
            "base"
        );

        // An `environment:` entry with no value blanks what a file set, rather than
        // deferring to it — the same rule as any other override, spelled out because the
        // shorthand looks like an omission.
        assert_eq!(
            read(
                "services:\n  dev:\n    image: x\n    env_file: base.env\n\
                 \x20   environment:\n      TIER:\n"
            )["TIER"],
            ""
        );
    }

    #[test]
    fn a_bad_env_file_entry_is_reported_rather_than_quietly_dropped() {
        let dir = std::env::temp_dir().join(format!("vk-compose-envbad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TmpDir(dir.clone());

        let go = |yaml: &str| -> Result<()> {
            let mut u = super::parse(yaml, &dir, &|_| None, None)?.pop().unwrap();
            super::resolve_env_files(&mut u)
        };

        // A listed file that is not there is an error unless it says otherwise — a typo in
        // a path must not quietly leave the environment short.
        let err = go("services:\n  dev:\n    image: x\n    env_file: missing.env\n").unwrap_err();
        assert!(format!("{err:#}").contains("missing.env"), "{err:#}");

        // A misspelled key in the mapping form is reported, not read as the plain path form
        // with the default `required` silently back in force.
        let err = go(
            "services:\n  dev:\n    image: x\n    env_file:\n      - path: missing.env\n\
                     \x20       requried: false\n",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("requried"), "{err:#}");

        // A line that is not KEY=VALUE names the file and the line, and nothing else: these
        // files hold credentials, and on the executor this error reaches a job log.
        std::fs::write(dir.join("bad.env"), "OK=1\nsk-a-real-looking-secret\n").unwrap();
        let err = go("services:\n  dev:\n    image: x\n    env_file: bad.env\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("bad.env:2"), "{msg}");
        assert!(
            !msg.contains("sk-a-real-looking-secret"),
            "leaked the line: {msg}"
        );

        // A name the guest's shell could not export is rejected where it is written: these
        // pairs are the guest's environment now, not just interpolation lookups.
        for line in ["=orphan\n", "TWO WORDS=1\n", "9LIVES=1\n"] {
            std::fs::write(dir.join("name.env"), line).unwrap();
            let err = go("services:\n  dev:\n    image: x\n    env_file: name.env\n").unwrap_err();
            assert!(
                format!("{err:#}").contains("not a usable variable name"),
                "{line:?}: {err:#}"
            );
        }
    }

    #[test]
    fn a_repeated_environment_name_keeps_only_its_last_value() {
        // The list form used to reach the unit as two entries; layering it over `env_file`
        // through the same upsert makes the later one win, as compose does.
        let u =
            one("services:\n  s:\n    image: x\n    environment:\n      - FOO=1\n      - FOO=2\n");
        assert_eq!(u.environment, vec![("FOO".to_string(), "2".to_string())]);
    }

    #[test]
    fn volumes_are_bind_mounts_or_declared_named_volumes() {
        let u = one("services:\n  s:\n    image: x\n    volumes:\n      - ./data:/data:ro\n");
        assert_eq!(u.volumes[0].host, PathBuf::from("/base/./data"));
        assert_eq!(u.volumes[0].guest, "/data");
        assert!(u.volumes[0].read_only && u.volumes[0].named.is_none());
        let named = "services:\n  s:\n    image: x\n    volumes:\n      - dbdata:/var/lib\n";
        let err = parse(named, Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("not declared"), "{err:#}");
        let err = super::parse_volume("dbdata:/var/lib", Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("top-level"), "{err:#}");
        // Neither a name nor a path: refused, never a bind relative to the file.
        for spec in ["data/sub:/x", "_x:/y"] {
            let err = super::parse_volume(spec, Path::new("/b")).unwrap_err();
            assert!(format!("{err:#}").contains("starts with / or ."), "{err:#}");
        }
        let err = super::parse_volume("./d.qcow2:/d:disk,size=0", Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("bad disk size"), "{err:#}");
    }

    /// The host's volumes for a test: `<dir>/volumes`, beside the run's state dir.
    fn volume_builtins(dir: &Path) -> Builtins {
        let state = dir.join("state");
        Builtins {
            state_dir: Some(state.clone()),
            persist_anchor: Some(state),
            volumes: Some(dir.join("volumes")),
            ..builtins("/ws", None)
        }
    }

    #[test]
    fn a_named_volume_is_a_disk_kept_with_the_project_or_on_the_host_under_its_name() {
        let dir = Path::new("/run");
        let yaml = "services:\n  db:\n    image: pg\n    volumes:\n      - data:/var/lib/pg\n\
                    \x20     - shared:/srv:rw\n      - ext:/ext\n\
                    volumes:\n  data:\n    x-virtkit: { size: 20G }\n  shared:\n    name: media\n\
                    \x20 ext:\n    external: true\n  unused: {}\n";
        let units = super::parse(
            yaml,
            Path::new("/p"),
            &|_| None,
            Some(&volume_builtins(dir)),
        )
        .unwrap();
        let v = &units[0].volumes;
        assert!(v.iter().all(|v| v.disk && !v.read_only && !v.is_file));
        assert_eq!(v[0].host, dir.join("state/volumes/data.qcow2"));
        assert_eq!(v[0].guest, "/var/lib/pg");
        assert_eq!(v[0].disk_size_mib, Some(20 * 1024));
        assert_eq!(
            v[0].named,
            Some(NamedVolume {
                name: "data".into(),
                shared: false,
                external: false
            })
        );
        assert_eq!(v[1].host, dir.join("volumes/media.qcow2"));
        let media = v[1].named.as_ref().unwrap();
        assert_eq!(
            (media.name.as_str(), media.shared, media.external),
            ("media", true, false)
        );
        assert_eq!(v[2].host, dir.join("volumes/ext.qcow2"));
        let ext = v[2].named.as_ref().unwrap();
        assert!(ext.shared && ext.external);
        // Without a durable state dir, the project's own are kept beside the file.
        let own = "services:\n  db:\n    image: pg\n    volumes: [data:/d]\nvolumes:\n  data:\n";
        let units = parse(own, Path::new("/p")).unwrap();
        assert_eq!(
            units[0].volumes[0].host,
            PathBuf::from("/p/.virtkit/volumes/data.qcow2")
        );
    }

    #[test]
    fn a_named_volume_is_mounted_read_write_and_declared_with_what_vk_reads() {
        let dir = Path::new("/run");
        let load = |yaml: &str| {
            super::parse(
                yaml,
                Path::new("/p"),
                &|_| None,
                Some(&volume_builtins(dir)),
            )
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
            .unwrap_err()
        };
        let svc = |mount: &str, decl: &str| {
            format!(
                "services:\n  s:\n    image: x\n    volumes: [\"{mount}\"]\nvolumes:\n  v:{decl}\n"
            )
        };
        for (yaml, says) in [
            (svc("v:/d:ro", ""), "read-write"),
            (svc("v:d", ""), "absolute"),
            (svc("v:/a b", ""), "whitespace"),
            (
                svc("v:/d", &format!(" {{ name: {} }}", "x".repeat(201))),
                "at most 200",
            ),
            (
                svc(
                    "v:/d",
                    " { name: m, x-virtkit: { size: 1G } }\n  w: { name: m, x-virtkit: { size: 2G } }",
                ),
                "two sizes",
            ),
            (svc("v:/d", " { driver: local }"), "driver"),
            (svc("v:/d", " { external: yes }"), "external"),
            (svc("v:/d", " { external: { name: x } }"), "deprecated"),
            (svc("v:/d", " { name: '../x' }"), "volume name"),
            (
                svc("v:/d", " { x-virtkit: { size: big } }"),
                "x-virtkit.size",
            ),
            (
                svc("v:/d", " { external: true, x-virtkit: { size: 1G } }"),
                "does not apply to an external volume",
            ),
        ] {
            let err = load(&yaml);
            assert!(err.contains(says), "{yaml}: {err}");
        }
        // Without a data directory, as on the GitLab executor, a host volume can be
        // parsed but cannot be mounted.
        let units = parse(&svc("v:/d", " { name: media }"), Path::new("/p")).unwrap();
        super::check_named_volumes(&units, &[false]).unwrap();
        for err in [
            super::check_named_volumes(&units, &[true]).unwrap_err(),
            ensure_disk_backing(&units[0].volumes[0]).unwrap_err(),
        ] {
            assert!(format!("{err:#}").contains("data directory"), "{err:#}");
        }
        assert!(parse(&svc("v:/d", ""), Path::new("/p")).is_ok());
        // A null `name:` or `external:` is as good as none: the file's own volume.
        let units = parse(&svc("v:/d", " { name: ~, external: ~ }"), Path::new("/p")).unwrap();
        assert!(!units[0].volumes[0].named.as_ref().unwrap().shared);
    }

    #[test]
    fn a_named_volume_is_one_services_at_a_time() {
        let twice = "services:\n  s:\n    image: x\n    volumes: [v:/a, v:/b]\nvolumes:\n  v:\n";
        let err = parse(twice, Path::new("/p")).unwrap_err();
        assert!(format!("{err:#}").contains("mounted twice"), "{err:#}");
        let shared = "services:\n  a:\n    image: x\n    volumes: [v:/d]\n  b:\n    image: x\n\
                      \x20   volumes: [v:/d]\n    profiles: [p]\nvolumes:\n  v:\n";
        let units = parse(shared, Path::new("/p")).unwrap();
        // A profile keeping one of the two down lets the other boot.
        super::check_named_volumes(&units, &[true, false]).unwrap();
        let err = super::check_named_volumes(&units, &[true, true]).unwrap_err();
        assert!(
            format!("{err:#}").contains("mounted by both services a and b"),
            "{err:#}"
        );
        // Both keys refer to the same host volume. The project's `m` is separate.
        let load = |b: &str| {
            super::parse(
                &format!(
                    "services:\n  a:\n    image: x\n    volumes: [v:/d]\n  b:\n    image: x\n\
                     \x20   volumes: [{b}:/d]\nvolumes:\n  v: {{ name: m }}\n  w: {{ name: m }}\n  m:\n"
                ),
                Path::new("/p"),
                &|_| None,
                Some(&volume_builtins(Path::new("/run"))),
            )
            .unwrap()
        };
        assert!(super::check_named_volumes(&load("w"), &[true, true]).is_err());
        super::check_named_volumes(&load("m"), &[true, true]).unwrap();
    }

    #[test]
    fn a_named_volumes_settings_interpolate() {
        let yaml = "services:\n  s:\n    image: x\n    volumes: [v:/d]\nvolumes:\n  v:\n\
                    \x20   name: ${N}\n    external: ${E:-false}\n    x-virtkit: { size: \"${S}\" }\n";
        let env = |name: &str| match name {
            "N" => Some("media".to_string()),
            "S" => Some("3G".to_string()),
            _ => None,
        };
        let builtins = volume_builtins(Path::new("/run"));
        let units = super::parse(yaml, Path::new("/p"), &env, Some(&builtins)).unwrap();
        let v = &units[0].volumes[0];
        assert_eq!(v.host, Path::new("/run/volumes/media.qcow2"));
        assert_eq!(v.disk_size_mib, Some(3 * 1024));
    }

    #[test]
    fn an_external_volume_is_never_made_and_another_on_first_use() {
        let dir = vk_testtmp::Scratch::dir("compose-named");
        let yaml = "services:\n  s:\n    image: x\n    volumes: [ext:/e, own:/o]\n\
                    volumes:\n  ext:\n    external: true\n  own:\n    x-virtkit: { size: 64M }\n";
        let units = super::parse(
            yaml,
            Path::new("/p"),
            &|_| None,
            Some(&volume_builtins(&dir)),
        )
        .unwrap();
        let (ext, own) = (&units[0].volumes[0], &units[0].volumes[1]);
        let err = ensure_disk_backing(ext).unwrap_err();
        assert!(
            format!("{err:#}").contains("external volume \"ext\" does not exist"),
            "{err:#}"
        );
        assert!(!ext.host.exists());
        // Only services selected for boot need their external volumes.
        assert!(super::check_named_volumes(&units, &[true]).is_err());
        super::check_named_volumes(&units, &[false]).unwrap();
        ensure_disk_backing(own).unwrap();
        assert!(own.host.is_file());
    }

    #[test]
    fn the_hosts_volumes_follow_vks_data_directory() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        assert_eq!(
            host_volumes(&env(&[("XDG_DATA_HOME", "/xdg"), ("HOME", "/h")])),
            Some(PathBuf::from("/xdg/virtkit/volumes"))
        );
        assert_eq!(
            host_volumes(&env(&[("XDG_DATA_HOME", "rel"), ("HOME", "/h")])),
            Some(PathBuf::from("/h/.local/share/virtkit/volumes"))
        );
        assert_eq!(host_volumes(&env(&[])), None);
    }

    #[test]
    fn volume_modes_ro_rw_overlay() {
        let rw = parse_volume("/src:/dst", Path::new("/b")).unwrap();
        assert!(!rw.read_only && !rw.overlay);
        let ro = parse_volume("/src:/dst:ro", Path::new("/b")).unwrap();
        assert!(ro.read_only && !ro.overlay);
        // overlay implies a read-only share plus the guest-side overlay flag.
        let ov = parse_volume("/src:/dst:overlay", Path::new("/b")).unwrap();
        assert!(ov.read_only && ov.overlay && !ov.persist);
        let bad = parse_volume("/src:/dst:rox", Path::new("/b")).unwrap_err();
        assert!(format!("{bad:#}").contains("unsupported mode"), "{bad:#}");
    }

    /// Create a per-test unix socket directory so these tests can run concurrently.
    fn socket_dir(name: &str) -> (PathBuf, PathBuf, std::os::unix::net::UnixListener) {
        let dir = std::env::temp_dir().join(format!("vk-sockvol-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("d.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        (dir, sock, listener)
    }

    #[test]
    fn volume_option_immutable_is_for_read_only_shares() {
        let base = Path::new("/b");
        let ro = parse_volume("/src:/dst:ro,immutable", base).unwrap();
        assert!(ro.immutable && ro.read_only);
        assert_eq!(ro.cache(), crate::vmm::ShareCache::Immutable);
        let ovl = parse_volume("/src:/dst:overlay,immutable", base).unwrap();
        assert!(ovl.immutable && ovl.overlay);
        assert_eq!(ovl.cache(), crate::vmm::ShareCache::Immutable);
        let plain = parse_volume("/src:/dst:ro", base).unwrap();
        assert!(!plain.immutable);
        assert_eq!(plain.cache(), crate::vmm::ShareCache::Auto);
        let err = parse_volume("/src:/dst:rw,immutable", base)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ro and overlay modes only"), "{err}");
        let err = parse_volume("/src:/dst:ro,immutable,immutable", base)
            .unwrap_err()
            .to_string();
        assert!(err.contains("more than once"), "{err}");
    }

    #[test]
    fn volume_socket_mode_explicit_and_detected() {
        let (dir, sock, _listener) = socket_dir("detect");
        let spec = format!("{}:/var/run/docker.sock", sock.display());

        // A bare socket source implies a socket forward.
        let detected = parse_volume(&spec, Path::new("/b")).unwrap();
        assert!(detected.socket && !detected.is_file && !detected.disk && !detected.read_only);
        // Explicit mode permits a missing source, which is checked at boot.
        let explicit = parse_volume(&format!("{spec}:socket"), Path::new("/b")).unwrap();
        assert!(explicit.socket);
        let later = parse_volume("/not/yet.sock:/g.sock:socket", Path::new("/b")).unwrap();
        assert!(later.socket);
        assert!(require_share_source(&later).is_err());
        assert!(require_share_source(&explicit).is_ok());
        // `optional` skips an absent socket like an absent bind source.
        assert!(
            super::parse_volume("/gone.sock:/g.sock:socket,optional", Path::new("/b"))
                .unwrap()
                .is_none()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn volume_socket_mode_rejects_what_cannot_be_forwarded() {
        let (dir, sock, _listener) = socket_dir("reject");
        let spec = format!("{}:/var/run/docker.sock", sock.display());

        // A socket cannot be shared read-only, overlaid or attached as a disk.
        for mode in ["ro", "overlay", "disk"] {
            let err = parse_volume(&format!("{spec}:{mode}"), Path::new("/b")).unwrap_err();
            assert!(
                format!("{err:#}").contains("unix socket"),
                "{mode}: {err:#}"
            );
        }
        // Nor can socket mode name a directory, or a guest path the cmdline cannot carry.
        let err = parse_volume(
            &format!("{}:/g.sock:socket", dir.display()),
            Path::new("/b"),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("needs a unix socket"),
            "{err:#}"
        );
        let err = parse_volume("/x.sock:/a,b.sock:socket", Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("may not contain"), "{err:#}");
        // A read-write directory remains a share.
        let plain = parse_volume(&format!("{}:/g", dir.display()), Path::new("/b")).unwrap();
        assert!(!plain.socket);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn volume_overlay_persist() {
        // `persist` keeps the overlay semantics and adds the disk-backed upper flag; the backing
        // path stays None until `map_service` (which knows the service name) settles it.
        let p = parse_volume("/src:/dst:overlay,persist", Path::new("/b")).unwrap();
        assert!(p.read_only && p.overlay && p.persist);
        assert_eq!(p.persist_backing, None);
        assert_eq!(p.disk_size_mib, None);

        // `size=` sizes the upper's backing ext4, in either order relative to `persist`.
        let sized = parse_volume("/src:/dst:overlay,persist,size=10G", Path::new("/b")).unwrap();
        assert_eq!(sized.disk_size_mib, Some(10 * 1024));
        let reordered =
            parse_volume("/src:/dst:overlay,size=10G,persist", Path::new("/b")).unwrap();
        assert!(reordered.persist);
        assert_eq!(reordered.disk_size_mib, Some(10 * 1024));

        // `persist` is an overlay-only refinement.
        for spec in ["/src:/dst:rw,persist", "/src:/dst:ro,persist"] {
            let err = parse_volume(spec, Path::new("/b")).unwrap_err();
            assert!(
                format!("{err:#}").contains("persist applies to overlay mode only"),
                "{err:#}"
            );
        }

        // A repeated `persist` is rejected rather than silently accepted.
        let err = parse_volume("/src:/dst:overlay,persist,persist", Path::new("/b")).unwrap_err();
        assert!(
            format!("{err:#}").contains("persist given more than once"),
            "{err:#}"
        );

        // Paths use `map_service`'s resolved anchor. Overlays have a per-service subdir
        // and a filename keyed by guest slug and hash.
        let p = persist_backing_path(Path::new("/state"), "db", "/var/lib/pgsql");
        assert_eq!(p.parent(), Some(Path::new("/state/overlays/db")));
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with("var-lib-pgsql-") && name.ends_with(".qcow2"),
            "{name}"
        );
        assert_eq!(
            persist_root_path(Path::new("/state"), "db"),
            Path::new("/state/roots/db.qcow2")
        );
        // Without a durable anchor, use the compose file's `.virtkit/` without nesting it.
        assert_eq!(virtkit_dir(Path::new("/proj")), Path::new("/proj/.virtkit"));
        assert_eq!(
            virtkit_dir(Path::new("/proj/.virtkit")),
            Path::new("/proj/.virtkit")
        );
        // Only a directory literally named `.virtkit` folds; one merely ending in that text
        // (component-wise `ends_with`, not a string suffix) still nests its own `.virtkit`.
        assert_eq!(
            virtkit_dir(Path::new("/proj/foo.virtkit")),
            Path::new("/proj/foo.virtkit/.virtkit")
        );
        assert_eq!(guest_slug("/var/lib/pgsql"), "var-lib-pgsql");
        assert_eq!(guest_slug("/"), "root");

        // No two distinct (service, guest) pairs share a backing file. A hyphenated service name
        // can't collide with another service's slug, and two guest paths that fold to the same
        // slug within one service stay distinct via the hash.
        let path = |svc, guest| persist_backing_path(Path::new("/state"), svc, guest);
        assert_ne!(path("db", "/primary/data"), path("db-primary", "/data"));
        assert_ne!(path("db", "/a/b"), path("db", "/a-b"));
    }

    #[test]
    fn volume_option_optional_skips_only_an_absent_source() {
        let dir = std::env::temp_dir().join(format!("vk-compose-optional-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("cfgdir")).unwrap();
        std::fs::write(dir.join("cfgfile"), "x").unwrap();
        let _guard = TmpDir(dir.clone());
        let vol = |spec: String| super::parse_volume(&spec, Path::new("/b")).unwrap();

        // Present directory and file sources retain the mode before `optional`.
        let d = vol(format!(
            "{}/cfgdir:/home/dev/.cfg:rw,optional",
            dir.display()
        ))
        .unwrap();
        assert!(!d.is_file && !d.read_only);
        let f = vol(format!(
            "{}/cfgfile:/home/dev/.cfgrc:ro,optional",
            dir.display()
        ))
        .unwrap();
        assert!(f.is_file && f.read_only);

        // An absent optional source contributes no mount and no error.
        assert!(
            vol(format!(
                "{}/missing:/home/dev/.cfg:rw,optional",
                dir.display()
            ))
            .is_none()
        );
        // Without the option, the same source remains a directory share.
        assert!(vol(format!("{}/missing:/home/dev/.cfg", dir.display())).is_some());

        // Repeated options are rejected rather than collapsed.
        let err = super::parse_volume("/src:/dst:ro,optional,optional", Path::new("/b"))
            .expect_err("a repeated option must not be silently accepted");
        assert!(
            format!("{err:#}").contains("optional given more than once"),
            "{err:#}"
        );

        // A dangling symlink remains a bind and fails source validation at boot.
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling")).unwrap();
        let dangling = vol(format!(
            "{}/dangling:/home/dev/.cfg:ro,optional",
            dir.display()
        ))
        .expect("a broken link is a misconfiguration, not an absence");
        assert!(super::require_share_source(&dangling).is_err());

        // An inaccessible source is an error, not an absent optional source.
        let walled = dir.join("walled");
        std::fs::create_dir_all(walled.join("inner")).unwrap();
        std::fs::set_permissions(&walled, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = super::parse_volume(
            &format!("{}/inner:/home/dev/.cfg:rw,optional", walled.display()),
            Path::new("/b"),
        );
        // Restore access before asserting so the guard can remove the directory on failure.
        std::fs::set_permissions(&walled, std::fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: geteuid always succeeds and touches no memory.
        // Root ignores the mode bits, so only assert where the denial actually happens.
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                format!("{:#}", err.unwrap_err()).contains("cannot stat"),
                "an unreadable source must not read as absent"
            );
        }
    }

    #[test]
    fn volume_option_optional_is_rejected_for_a_disk() {
        // Disk volumes create absent backing files, so `optional` cannot skip them.
        let err = parse_volume("/data.ext4:/var/wab:disk,optional", Path::new("/b")).unwrap_err();
        assert!(
            format!("{err:#}").contains("optional does not apply to disk mode"),
            "{err:#}"
        );
    }

    #[test]
    fn optional_binds_drop_out_of_a_service() {
        let dir = std::env::temp_dir().join(format!("vk-compose-optsvc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("here")).unwrap();
        let _guard = TmpDir(dir.clone());
        let u = one(&format!(
            "services:\n  s:\n    image: x\n    volumes:\n\
             \x20     - {0}/here:/here:rw,optional\n      - {0}/gone:/gone:ro,optional\n",
            dir.display()
        ));
        assert_eq!(u.volumes.len(), 1, "only the present source is mounted");
        assert_eq!(u.volumes[0].guest, "/here");
    }

    #[test]
    fn volume_mode_disk() {
        // A bare `disk`: read-write, no overlay/is_file, no explicit size.
        let d = parse_volume("/data.ext4:/var/wab:disk", Path::new("/b")).unwrap();
        assert!(d.disk && !d.read_only && !d.overlay && !d.is_file);
        assert_eq!(d.disk_size_mib, None);

        // `size=` is a comma refinement of the mode, parsed the same way `--mem` is.
        let sized = parse_volume("/data.ext4:/var/wab:disk,size=10G", Path::new("/b")).unwrap();
        assert!(sized.disk);
        assert_eq!(sized.disk_size_mib, Some(10 * 1024));

        // `size=` only makes sense where a backing ext4 is created (disk or overlay,persist).
        let err = parse_volume("/src:/dst:ro,size=10G", Path::new("/b")).unwrap_err();
        assert!(
            format!("{err:#}").contains("size= applies to disk or overlay,persist mode"),
            "{err:#}"
        );

        // An unrecognized option is rejected rather than silently ignored.
        let err = parse_volume("/data.ext4:/var/wab:disk,bogus=1", Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("unknown option"), "{err:#}");

        // A repeated `size=` is rejected rather than letting the last one silently win.
        let err =
            parse_volume("/data.ext4:/var/wab:disk,size=1G,size=2G", Path::new("/b")).unwrap_err();
        assert!(
            format!("{err:#}").contains("size= given more than once"),
            "{err:#}"
        );

        // A directory source makes no sense for a disk's backing file.
        let tmp = std::env::temp_dir().join(format!("vk-compose-diskdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let err =
            parse_volume(&format!("{}:/var/wab:disk", tmp.display()), Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("not a directory"), "{err:#}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Concurrent creators all succeed and leave one backing file. Cleanup removes only stale
    /// temporary files.
    #[test]
    fn a_disk_backing_is_made_once_by_racing_boots() {
        let dir = vk_testtmp::Scratch::dir("compose-disk-race");
        let target = dir.join("new/volumes/media.qcow2");
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    start.wait();
                    create_qcow2_ext4(&target, Some(32)).unwrap();
                });
            }
        });
        let made: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(made, [target.as_path()]);
        let before = std::fs::read(&target).unwrap();
        // A later request for a larger disk preserves the original.
        create_qcow2_ext4(&target, Some(64)).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), before);

        let target = dir.join("media.qcow2");
        let stale = dir.join(".media.qcow2.vk-disk-tmp-1");
        let young = dir.join(".media.qcow2.vk-disk-tmp-2");
        for tmp in [&stale, &young] {
            std::fs::write(tmp, "").unwrap();
        }
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(48 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .and_then(|f| f.set_modified(old))
            .unwrap();
        create_qcow2_ext4(&target, Some(32)).unwrap();
        assert!(!stale.exists() && young.exists());
    }

    #[test]
    fn a_disk_no_guest_could_mount_is_refused() {
        for spec in [
            "./d.qcow2:/d:disk,size=0",
            "./d.qcow2:/a,b:disk",
            "./d.qcow2:/a b:disk",
        ] {
            assert!(parse_volume(spec, Path::new("/b")).is_err(), "{spec}");
        }
    }

    #[test]
    fn ensure_disk_backing_creates_once_and_reuses() {
        let dir = std::env::temp_dir().join(format!("vk-compose-diskfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let host = dir.join("nested/data.ext4");

        let vol = parse_volume(
            &format!("{}:/var/wab:disk", host.display()),
            Path::new("/b"),
        )
        .unwrap();
        assert!(!vol.host.exists(), "backing file must not exist yet");
        ensure_disk_backing(&vol).unwrap();
        assert!(vol.host.is_file(), "first call creates the backing file");
        let created_len = std::fs::metadata(&vol.host).unwrap().len();
        assert!(
            crate::qcow2::Qcow2::open(&vol.host).unwrap().virtual_size()
                >= DEFAULT_DISK_VOLUME_MIB << 20,
            "a qcow2 holding at least the volume's free space"
        );
        assert!(
            created_len < 64 << 20,
            "holding the fresh filesystem's metadata only, not the whole volume ({created_len} bytes)"
        );
        assert!(
            crate::ext4::fs_uuid(&vol.host).is_some(),
            "a formatted ext4 sits inside it"
        );
        assert_eq!(
            crate::ext4::has_journal(&vol.host),
            Some(true),
            "a persistent volume carries a journal"
        );
        assert!(
            std::fs::read_dir(dir.join("nested"))
                .unwrap()
                .filter_map(|e| e.ok())
                .all(|e| !e.file_name().to_string_lossy().contains("vk-disk-raw")),
            "the raw scratch file must not be left behind"
        );
        assert_eq!(
            std::fs::metadata(&vol.host).unwrap().permissions().mode() & 0o777,
            0o600,
            "a fresh backing file must not be group/other accessible"
        );
        assert!(
            std::fs::read_dir(dir.join("nested"))
                .unwrap()
                .filter_map(|e| e.ok())
                .all(|e| !e.file_name().to_string_lossy().contains("vk-disk-tmp")),
            "the publish temp file must not be left behind"
        );

        // A second call (a later boot) must not reformat: write a marker byte and confirm it
        // survives, which a reformat would wipe.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&vol.host)
                .unwrap();
            f.write_all(b"\xAB").unwrap();
        }
        ensure_disk_backing(&vol).unwrap();
        let mut marker = [0u8; 1];
        {
            use std::io::Read;
            std::fs::File::open(&vol.host)
                .unwrap()
                .read_exact(&mut marker)
                .unwrap();
        }
        assert_eq!(
            marker[0], 0xAB,
            "an existing backing file must be reused as-is"
        );
        assert_eq!(
            std::fs::metadata(&vol.host).unwrap().len(),
            created_len,
            "reusing must not resize"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_share_source_that_cannot_be_served_is_refused_while_a_disk_backing_file_is_not() {
        let dir = std::env::temp_dir().join(format!("vk-compose-sharesrc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("present")).unwrap();
        std::fs::write(dir.join("conf"), b"x").unwrap();
        let _guard = TmpDir(dir.clone());
        let vol = |spec: String| parse_volume(&spec, Path::new("/b")).unwrap();
        let at = |name: &str| format!("{}/{name}", dir.display());

        require_share_source(&vol(format!("{}:/x", at("present")))).unwrap();
        require_share_source(&vol(format!("{}:/etc/x", at("conf")))).unwrap();

        // A missing source would yield a mount that fails every guest access. Reject every
        // mode and name the bad path.
        for mode in ["rw", "ro", "overlay"] {
            let err = require_share_source(&vol(format!("{}:/x:{mode}", at("gone")))).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(&at("gone")), "{err}");
            assert!(err.contains("does not exist"), "{err}");
        }

        // The single-file server follows file symlinks. Directory symlinks fail because the
        // directory server opens the share root with `O_NOFOLLOW` and serves the link itself.
        std::os::unix::fs::symlink(dir.join("conf"), dir.join("link-file")).unwrap();
        std::os::unix::fs::symlink(dir.join("present"), dir.join("link-dir")).unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling")).unwrap();
        require_share_source(&vol(format!("{}:/etc/x", at("link-file")))).unwrap();
        let err = require_share_source(&vol(format!("{}:/x", at("link-dir")))).unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink to a directory"),
            "{err:#}"
        );
        // A dangling link is reported as the broken link it is, not as a missing path.
        let err = require_share_source(&vol(format!("{}:/x", at("dangling")))).unwrap_err();
        assert!(format!("{err:#}").contains("leads nowhere"), "{err:#}");

        let fifo = std::ffi::CString::new(at("pipe")).unwrap();
        // SAFETY: mkfifo on a path in our own temp dir; no memory is touched.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let err = require_share_source(&vol(format!("{}:/x", at("pipe")))).unwrap_err();
        assert!(
            format!("{err:#}").contains("neither a file nor a directory"),
            "{err:#}"
        );

        // Reject sources whose shape changed after parsing; files and directories use
        // different share servers.
        let v = vol(format!("{}:/x", at("later")));
        std::fs::write(dir.join("later"), b"").unwrap();
        let err = require_share_source(&v).unwrap_err();
        assert!(format!("{err:#}").contains("it was a directory"), "{err:#}");

        // A missing disk backing file is valid because it is created and formatted on first use.
        require_share_source(&vol(format!("{}:/data:disk", at("gone.ext4")))).unwrap();
    }

    #[test]
    fn symlink_specs_are_absolute_and_cmdline_safe() {
        // happy path
        assert_eq!(
            parse_symlink("/host/file:/etc/creds").unwrap(),
            ("/host/file".to_string(), "/etc/creds".to_string())
        );
        // a DST containing ':' round-trips via the first-colon split
        assert_eq!(
            parse_symlink("/a:/weird:name").unwrap(),
            ("/a".to_string(), "/weird:name".to_string())
        );
        // relative SRC, missing colon, and cmdline separators are rejected
        assert!(parse_symlink("rel:/dst").is_err());
        assert!(parse_symlink("/no-colon").is_err());
        assert!(parse_symlink("/a,b:/c").is_err());
        assert!(parse_symlink("/a b:/c").is_err());
    }

    #[test]
    fn depends_on_orders_and_rejects_unknown_or_unmet_conditions() {
        let units = parse(
            "services:\n  a:\n    image: x\n    depends_on: [b]\n  b:\n    image: y\n",
            Path::new("/b"),
        )
        .unwrap();
        let order = boot_order(&units).unwrap();
        let pos = |n: &str| order.iter().position(|&i| units[i].name == n).unwrap();
        assert!(pos("b") < pos("a"));
        // unknown dep + cycle
        let unknown = parse(
            "services:\n  a:\n    image: x\n    depends_on: [nope]\n",
            Path::new("/b"),
        )
        .unwrap();
        assert!(boot_order(&unknown).is_err());
        let cycle = parse(
            "services:\n  a:\n    image: x\n    depends_on: [b]\n  b:\n    image: y\n    depends_on: [a]\n",
            Path::new("/b"),
        )
        .unwrap();
        assert!(boot_order(&cycle).is_err());
        // condition map: healthy needs the dependency's healthcheck; an unknown one is refused
        let healthy = "services:\n  a:\n    image: x\n    depends_on:\n      b:\n        condition: service_healthy\n  b:\n    image: y\n";
        let err = parse(healthy, Path::new("/b")).unwrap_err();
        assert!(
            format!("{err:#}").contains("declares no healthcheck"),
            "{err:#}"
        );
        let unknown = healthy.replace("service_healthy", "service_happy");
        let err = parse(&unknown, Path::new("/b")).unwrap_err();
        assert!(format!("{err:#}").contains("unknown condition"), "{err:#}");
    }

    #[test]
    fn profiles_gate_the_start_set() {
        let units = parse(
            "services:\n\
             \x20 web:\n    image: w\n    depends_on: [db]\n\
             \x20 db:\n    image: d\n    profiles: [full]\n\
             \x20 debug:\n    image: g\n    profiles: [debug]\n",
            Path::new("/b"),
        )
        .unwrap();
        let by = |name: &str| units.iter().position(|u| u.name == name).unwrap();
        // no profile active: web starts, and pulls in db (an enabled service depends
        // on it — compose implicitly enables dependencies); debug stays down.
        let on = enabled(&units, &[]);
        assert!(on[by("web")] && on[by("db")]);
        assert!(!on[by("debug")]);
        // activating the profile brings debug up too.
        let on = enabled(&units, &["debug".to_string()]);
        assert!(on[by("debug")]);
        // a profiled unit nothing depends on and no active profile: everything down.
        let solo = parse(
            "services:\n  x:\n    image: i\n    profiles: [a, b]\n",
            Path::new("/b"),
        )
        .unwrap();
        assert_eq!(enabled(&solo, &[]), [false]);
        assert_eq!(enabled(&solo, &["b".to_string()]), [true]);
    }

    #[test]
    fn dependency_closure_is_transitive_and_excludes_the_root() {
        let units = parse(
            "services:\n\
             \x20 a:\n    image: i\n    depends_on: [b]\n\
             \x20 b:\n    image: i\n    depends_on: [c]\n\
             \x20 c:\n    image: i\n    profiles: [x]\n\
             \x20 d:\n    image: i\n",
            Path::new("/b"),
        )
        .unwrap();
        let by = |n: &str| units.iter().position(|u| u.name == n).unwrap();
        let on = dependency_closure(&units, by("a"));
        // b and c (transitively, despite c's profile) — never a itself, never d.
        assert!(on[by("b")] && on[by("c")]);
        assert!(!on[by("a")] && !on[by("d")]);
        // a leaf has an empty closure.
        assert!(dependency_closure(&units, by("d")).iter().all(|x| !x));
    }

    #[test]
    fn merged_config_layers_compose_overrides() {
        let image = RunConfig {
            env: vec![("PATH".into(), "/bin".into()), ("PORT".into(), "1".into())],
            user: "svc".into(),
            workdir: "/srv".into(),
            entrypoint: vec!["/bin/app".into()],
            cmd: vec!["--serve".into()],
            exposed_ports: vec![5432],
            ..Default::default()
        };
        let mut unit = one("services:\n  s:\n    image: x\n    environment: [PORT=2]\n");
        // env upserts; everything else keeps the image defaults
        let m = merged_config(&image, &unit);
        // the readiness port gate is an image property preserved across the merge
        assert_eq!(m.exposed_ports, [5432]);
        assert_eq!(
            m.env,
            [
                ("PATH".to_string(), "/bin".to_string()),
                ("PORT".to_string(), "2".to_string())
            ]
        );
        assert_eq!(m.argv(), ["/bin/app", "--serve"]);
        assert_eq!((m.user.as_str(), m.workdir.as_str()), ("svc", "/srv"));
        // command alone replaces cmd, keeps entrypoint
        unit.command = Some(vec!["--other".into()]);
        assert_eq!(merged_config(&image, &unit).argv(), ["/bin/app", "--other"]);
        // entrypoint alone replaces entrypoint AND drops the image cmd
        unit.command = None;
        unit.entrypoint = Some(vec!["/bin/sh".into()]);
        assert_eq!(merged_config(&image, &unit).argv(), ["/bin/sh"]);
        // user override
        unit.user = Some("root".into());
        assert_eq!(merged_config(&image, &unit).user, "root");
    }

    #[test]
    fn an_entrypoint_unit_boots_its_compose_override_as_pid_1() {
        // `init: entrypoint` execs the unit's merged argv as PID 1 (see vk-agent's
        // `image_init_candidates`), so a compose override has to reach that argv — the
        // image's own ENTRYPOINT+CMD is only the default underneath it.
        let unit = one(
            "services:\n  s:\n    image: x\n    command: [--config, /etc/app.toml]\n\
             \x20   x-virtkit: { init: entrypoint }\n",
        );
        assert_eq!(unit.init, crate::fullvm::InitSource::Entrypoint);
        let image = RunConfig {
            entrypoint: vec!["/prepare-machine.sh".into()],
            cmd: vec!["/sbin/init".into()],
            workdir: "/srv".into(),
            ..Default::default()
        };
        let cfg = merged_config(&image, &unit);
        assert_eq!(
            cfg.argv(),
            ["/prepare-machine.sh", "--config", "/etc/app.toml"]
        );
        // the entrypoint's cwd, which the agent chdirs to before the exec
        assert_eq!(cfg.workdir, "/srv");
    }

    #[test]
    fn init_argv_reaches_the_boot_config_of_an_image_init_unit_only() {
        let listed = one(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      init: image\n      \
             init_argv: [/lib/systemd/systemd, --log-level=info]\n",
        );
        let cfg = merged_config(&RunConfig::default(), &listed);
        assert_eq!(
            cfg.handoff.init,
            ["/lib/systemd/systemd", "--log-level=info"]
        );
        // prepare rides alongside it, and is all a unit may set
        let prepared = one(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      init: image\n      \
             prepare: /usr/local/bin/setup.sh --ci\n",
        );
        let cfg = merged_config(&RunConfig::default(), &prepared);
        assert_eq!(cfg.handoff.prepare, ["/usr/local/bin/setup.sh", "--ci"]);
        assert!(cfg.handoff.init.is_empty());
        // a string splits like `command:`
        let split = one(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      init: image\n      \
             init_argv: \"/sbin/init --unit='multi-user.target' 'a b'\"\n",
        );
        assert_eq!(
            split.handoff.init,
            ["/sbin/init", "--unit=multi-user.target", "a b"]
        );
        // absent: nothing rides the boot config, and the agent execs /sbin/init
        let bare = one("services:\n  s:\n    image: x\n    x-virtkit: { init: image }\n");
        assert!(
            merged_config(&RunConfig::default(), &bare)
                .handoff
                .is_empty()
        );
        // only the image's own init takes it, and it has to name a program
        for (yaml, want) in [
            (
                "{ init: entrypoint, init_argv: [/sbin/init] }",
                "needs `init: image`",
            ),
            ("{ init_argv: [/sbin/init] }", "needs `init: image`"),
            ("{ init: image, init_argv: [] }", "names no program"),
            ("{ init: image, init_argv: [''] }", "empty string"),
            (
                "{ init: entrypoint, root: ro }",
                "`root: ro` needs `init: image`",
            ),
            ("{ init: image, root: yes }", "expected \"rw\" or \"ro\""),
            (
                "{ prepare: /setup.sh }",
                "x-virtkit.prepare needs `init: image`",
            ),
            ("{ init: image, prepare: '' }", "names no program"),
        ] {
            let yaml = format!("services:\n  s:\n    image: x\n    x-virtkit: {yaml}\n");
            let Err(err) = parse(&yaml, Path::new("/base")) else {
                panic!("{yaml}: accepted");
            };
            let err = format!("{err:#}");
            assert!(err.contains(want), "{yaml}: {err}");
        }
    }

    #[test]
    fn login_env_reaches_the_boot_config() {
        use vk_core::runcfg::LoginEnv;
        let names = |n: &[&str]| Some(LoginEnv::Names(n.iter().map(|n| n.to_string()).collect()));
        // Even if an image supplied a login policy, the service would ignore it.
        let image = RunConfig {
            env: vec![("PATH".into(), "/image/bin".into())],
            login_env: Some(LoginEnv::All),
            ..Default::default()
        };
        for (x_virtkit, want) in [
            // Absent stays unresolved: the agent knows which init it boots.
            ("{}", None),
            ("{ init: image }", None),
            ("{ login_env: all }", Some(LoginEnv::All)),
            ("{ login_env: [] }", names(&[])),
            ("{ login_env: [MARK, PATH] }", names(&["MARK", "PATH"])),
            ("{ login_env: [all], init: image }", names(&["all"])),
            ("{ login_env: all, init: entrypoint }", Some(LoginEnv::All)),
        ] {
            let yaml = format!("services:\n  s:\n    image: x\n    x-virtkit: {x_virtkit}\n");
            let cfg = merged_config(&image, &one(&yaml));
            assert_eq!(cfg.login_env, want, "{x_virtkit}");
            // The commands vk runs keep the whole environment.
            assert_eq!(cfg.env, image.env, "{x_virtkit}");
        }
        assert_eq!(one("services:\n  s:\n    image: x\n").login_env, None);

        for (value, want) in [
            ("\"${A}\"", Some(LoginEnv::All)),
            ("[\"${N}\"]", names(&["MARK"])),
        ] {
            let units = super::parse(
                &format!(
                    "services:\n  s:\n    image: x\n    x-virtkit: {{ login_env: {value} }}\n"
                ),
                Path::new("/base"),
                &|name| match name {
                    "A" => Some("all".to_string()),
                    "N" => Some("MARK".to_string()),
                    _ => None,
                },
                None,
            )
            .unwrap();
            assert_eq!(units[0].login_env, want, "{value}");
        }

        for (value, got) in [
            ("none", "\"none\""),
            ("''", "\"\""),
            ("null", "null"),
            ("", "null"),
            ("true", "true"),
            ("{ A: 1 }", "{\"A\":1}"),
            ("[1]", "[1]"),
            ("[A, 'B C']", "[\"A\",\"B C\"]"),
            ("['']", "[\"\"]"),
        ] {
            let yaml = format!(
                "services:\n  s:\n    image: x\n    x-virtkit:\n      login_env: {value}\n"
            );
            let err = format!("{:#}", parse(&yaml, Path::new("/base")).unwrap_err());
            let want = format!(
                "x-virtkit.login_env: expected \"all\" or a list of variable names, got {got}"
            );
            assert!(err.contains(&want), "{value}: {err}");
        }
    }

    #[test]
    fn x_virtkit_kernel_args_are_split_checked_and_interpolated() {
        assert!(
            one("services:\n  s:\n    image: x\n")
                .kernel_args
                .is_empty()
        );
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: \
             { kernel_args: [vsyscall=xonly, \"mitigations=off nokaslr\"] }\n");
        assert_eq!(
            u.kernel_args,
            ["vsyscall=xonly", "mitigations=off", "nokaslr"]
        );
        let units = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { kernel_args: [\"${A}\"] }\n",
            Path::new("/base"),
            &|name| (name == "A").then(|| "vsyscall=xonly".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(units[0].kernel_args, ["vsyscall=xonly"]);
        // An entry left blank by its variable adds nothing.
        let units = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { kernel_args: [\"${K:-}\", \" \", quiet] }\n",
            Path::new("/base"),
            &|_| None,
            None,
        )
        .unwrap();
        assert_eq!(units[0].kernel_args, ["quiet"]);
        for (list, want) in [
            (
                "[init=/bin/sh]",
                "x-virtkit.kernel_args: `init=/bin/sh` would override vk's own kernel arguments",
            ),
            (
                "[quiet, \"--\"]",
                "x-virtkit.kernel_args: `--` would override vk's own kernel arguments",
            ),
            ("quiet", "invalid type"),
        ] {
            let yaml = format!(
                "services:\n  s:\n    image: x\n    x-virtkit: {{ kernel_args: {list} }}\n"
            );
            let err = format!("{:#}", parse(&yaml, Path::new("/base")).unwrap_err());
            assert!(err.contains(want), "{list}: {err}");
        }
    }

    #[test]
    fn x_virtkit_marker_sets_the_init_kernel_axes() {
        use crate::fullvm::{InitSource, KernelSource};
        // no marker → Default/Default (today's behavior)
        let u = one("services:\n  s:\n    image: x\n");
        assert_eq!(u.init, InitSource::Default);
        assert_eq!(u.kernel, KernelSource::Default);
        // both axes set to image
        let u =
            one("services:\n  s:\n    image: x\n    x-virtkit: { init: image, kernel: image }\n");
        assert_eq!(u.init, InitSource::Image);
        assert_eq!(u.kernel, KernelSource::IMAGE);
        // partial: only init
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { init: image }\n");
        assert_eq!(u.init, InitSource::Image);
        assert_eq!(u.kernel, KernelSource::Default);
        // partial: only kernel, and a path value → Path
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { kernel: /boot/vmlinux }\n");
        assert_eq!(u.init, InitSource::Default);
        assert_eq!(u.kernel, KernelSource::Path("/boot/vmlinux".into()));
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { kernel: k/vmlinux }\n");
        assert_eq!(u.kernel, KernelSource::Path("/base/k/vmlinux".into()));
        let err = parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { kernel: ~/vmlinux }\n",
            Path::new("/base"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("~ expansion"), "{err:#}");
        // a map names a kernel in the service image: its file, or the image's default
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: \
             { kernel: { path: /boot/vmlinuz-6.1 } }\n");
        assert_eq!(
            u.kernel,
            KernelSource::image_file("/boot/vmlinuz-6.1").unwrap()
        );
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { kernel: {} }\n");
        assert_eq!(u.kernel, KernelSource::IMAGE);
        // `from` takes the kernel and its modules from another image, interpolated like the
        // rest of the file.
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: \
             { kernel: { from: docker.io/library/debian:13 } }\n");
        assert_eq!(
            u.kernel,
            KernelSource::image(Some("docker.io/library/debian:13"), None).unwrap()
        );
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: \
             { kernel: { from: local/k, path: /boot/vmlinuz-6.1 } }\n");
        assert_eq!(
            u.kernel,
            KernelSource::image(Some("local/k"), Some("/boot/vmlinuz-6.1")).unwrap()
        );
        let units = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { kernel: { from: \"${K}\" } }\n",
            Path::new("/base"),
            &|name| (name == "K").then(|| "local/k".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(units[0].kernel.from_image(), Some("local/k"));
        for (map, want) in [
            (
                "{ path: boot/vmlinuz }",
                "x-virtkit.kernel: \"boot/vmlinuz\": a kernel path in an image must be absolute",
            ),
            (
                "{ from: ./kernels }",
                "x-virtkit.kernel: \"./kernels\": a kernel image must be an image reference, not \
                 a path",
            ),
            (
                "{ from: /srv/kernels, path: /boot/vmlinuz }",
                "a kernel image must be an image reference, not a path",
            ),
            ("{ from: \"\" }", "a kernel image reference cannot be empty"),
            ("{ file: /boot/vmlinuz }", "unknown field `file`"),
            ("[/boot/vmlinuz]", "kernel wants"),
        ] {
            let yaml =
                format!("services:\n  s:\n    image: x\n    x-virtkit: {{ kernel: {map} }}\n");
            let err = format!("{:#}", parse(&yaml, Path::new("/base")).unwrap_err());
            assert!(err.contains(want), "{map}: {err}");
        }
        // entrypoint: PID 1 is the image's ENTRYPOINT, which may exec the real init
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { init: entrypoint }\n");
        assert_eq!(u.init, InitSource::Entrypoint);
        assert!(u.init.is_image()); // boots through the preinit handoff, like image
        // explicit "default" is the same as absent
        let u = one(
            "services:\n  s:\n    image: x\n    x-virtkit: { init: default, kernel: default }\n",
        );
        assert_eq!(u.init, InitSource::Default);
        assert_eq!(u.kernel, KernelSource::Default);
        // a bad init value errors naming it; an unknown x-virtkit subkey errors
        assert!(
            parse(
                "services:\n  s:\n    image: x\n    x-virtkit: { init: systemd }\n",
                Path::new("/b")
            )
            .is_err()
        );
        assert!(
            parse(
                "services:\n  s:\n    image: x\n    x-virtkit: { foo: bar }\n",
                Path::new("/b")
            )
            .is_err()
        );
        // an unrelated x-* key is still a hard error (only x-virtkit is recognized)
        assert!(
            parse(
                "services:\n  s:\n    image: x\n    x-bake: {}\n",
                Path::new("/b")
            )
            .is_err()
        );
    }

    #[test]
    fn x_virtkit_sizing_parses_and_validates() {
        // absent = None: the consumer's default sizing applies
        let u = one("services:\n  s:\n    image: x\n");
        assert_eq!((u.cpus, u.mem), (None, None));
        // number and string scalars both work; mem takes G/M/MiB forms
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { cpus: 4, mem: 512M }\n");
        assert_eq!(u.cpus, Some(4));
        assert_eq!(u.mem.as_deref(), Some("512M"));
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { cpus: \"8\", mem: 2G }\n");
        assert_eq!((u.cpus, u.mem.as_deref()), (Some(8), Some("2G")));
        // sizing composes with the other axes under one marker
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { init: image, mem: 2G }\n");
        assert_eq!(u.init, crate::fullvm::InitSource::Image);
        assert_eq!((u.cpus, u.mem.as_deref()), (None, Some("2G")));
        // a ${VAR} reference sizes a service from the environment
        let u = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      cpus: ${N}\n      mem: ${M}\n",
            Path::new("/b"),
            &vars(&[("N", "6"), ("M", "3G")]),
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!((u.cpus, u.mem.as_deref()), (Some(6), Some("3G")));
        // reclaim rides the same marker: absent = the consumer's default, else a policy
        assert_eq!(u.reclaim, None);
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { reclaim: off }\n");
        assert_eq!(u.reclaim, Some(vk_core::reclaim::Policy::Off));
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { reclaim: 10% }\n");
        assert_eq!(u.reclaim, Some(vk_core::reclaim::Policy::Percent(10)));
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { reclaim: 256M }\n");
        assert_eq!(u.reclaim, Some(vk_core::reclaim::Policy::Floor(256)));
        assert!(
            parse(
                "services:\n  s:\n    image: x\n    x-virtkit: { reclaim: lots }\n",
                Path::new("/b")
            )
            .is_err()
        );
        // dax rides it too: absent = the consumer's default, else a window or off
        assert_eq!(u.dax, None);
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { dax: off }\n");
        assert_eq!(u.dax, Some(crate::vmm::Dax::Off));
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { dax: 2G }\n");
        assert_eq!(
            u.dax,
            Some(crate::vmm::Dax::Inode {
                window: Some(2 << 30),
                min: crate::vmm::DAX_INODE_MIN_DEFAULT
            })
        );
        for bad in ["lots", "1M", "1023K"] {
            assert!(
                parse(
                    &format!("services:\n  s:\n    image: x\n    x-virtkit: {{ dax: {bad} }}\n"),
                    Path::new("/b")
                )
                .is_err(),
                "dax: {bad} should be rejected"
            );
        }
        // zero and garbage fail the load, not a later boot
        for marker in ["{ cpus: 0 }", "{ cpus: two }", "{ mem: 0 }", "{ mem: big }"] {
            assert!(
                parse(
                    &format!("services:\n  s:\n    image: x\n    x-virtkit: {marker}\n"),
                    Path::new("/b")
                )
                .is_err(),
                "{marker} should be rejected"
            );
        }
    }

    #[test]
    fn x_virtkit_usb_lists_the_devices_as_written() {
        assert!(one("services:\n  s:\n    image: x\n").usb.is_empty());
        let u =
            one("services:\n  s:\n    image: x\n    x-virtkit: { usb: [\"10c4:ea60\", 1-2] }\n");
        assert_eq!(u.usb, ["10c4:ea60", "1-2"]);
        // An entry that interpolates to nothing adds no device.
        let u = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit: { usb: [\"${DONGLE:-}\", \" 1/4 \"] }\n",
            Path::new("/b"),
            &vars(&[]),
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(u.usb, ["1/4"]);
    }

    #[test]
    fn x_virtkit_smbios_gives_the_guest_an_identity() {
        let smbios = |value: &str| {
            parse(
                &format!("services:\n  s:\n    image: x\n    x-virtkit: {{ {value} }}\n"),
                Path::new("/base"),
            )
            .map(|mut units| units.pop().unwrap().smbios)
        };
        for off in ["cpus: 2", "smbios: false", "smbios: \"False\"", "smbios:"] {
            assert_eq!(smbios(off).unwrap(), None, "{off}");
        }
        for generated in [
            "smbios: true",
            "smbios: \"True\"",
            "smbios: {}",
            "smbios: { uuid: \"\", serial: \" \" }",
        ] {
            assert_eq!(
                smbios(generated).unwrap(),
                Some(Smbios::default()),
                "{generated}"
            );
        }
        let text = "4c4c4544-0042-3510-8054-b7c04f4a3732";
        let uuid = [
            0x4c, 0x4c, 0x45, 0x44, 0x00, 0x42, 0x35, 0x10, 0x80, 0x54, 0xb7, 0xc0, 0x4f, 0x4a,
            0x37, 0x32,
        ];
        for spelled in [text.to_string(), text.to_uppercase()] {
            assert_eq!(
                smbios(&format!("smbios: {{ uuid: {spelled}, serial: 0042 A }}")).unwrap(),
                Some(Smbios {
                    uuid: Some(uuid),
                    serial: Some("0042 A".into()),
                    uuid_file: None,
                })
            );
        }
        assert_eq!(uuid_text(&uuid), text);
        // A persistent root keeps the generated UUID beside it.
        assert_eq!(
            smbios("smbios: true, persist_root: true").unwrap(),
            Some(Smbios {
                uuid_file: Some("/base/.virtkit/roots/s.qcow2.uuid".into()),
                ..Default::default()
            })
        );
        let long = "x".repeat(MAX_SERIAL + 1);
        for (bad, named) in [
            ("smbios: maybe".to_string(), "x-virtkit.smbios"),
            ("smbios: [a]".into(), "expected true, false"),
            ("smbios: { sku: a }".into(), "sku"),
            ("smbios: { uuid: [a] }".into(), "smbios.uuid: expected text"),
            (
                "smbios: { serial: { a: b } }".into(),
                "smbios.serial: expected text",
            ),
            ("smbios: { uuid: 42 }".into(), "smbios.uuid"),
            (
                format!("smbios: {{ uuid: {} }}", text.replace('-', "")),
                "smbios.uuid",
            ),
            (
                "smbios: { uuid: 00000000-0000-0000-0000-000000000000 }".into(),
                "smbios.uuid",
            ),
            (
                "smbios: { uuid: ffffffff-ffff-ffff-ffff-ffffffffffff }".into(),
                "smbios.uuid",
            ),
            (format!("smbios: {{ serial: {long} }}"), "smbios.serial"),
            ("smbios: { serial: \"é\" }".into(), "smbios.serial"),
            ("smbios: { serial: \"a\\n\" }".into(), "smbios.serial"),
        ] {
            let err = format!("{:#}", smbios(&bad).unwrap_err());
            assert!(err.contains(named), "{bad}: {err}");
        }
    }

    #[test]
    fn x_virtkit_nested_opts_one_service_in() {
        // absent = off: an unmarked service keeps VMX/SVM masked
        assert!(!one("services:\n  s:\n    image: x\n").nested);
        assert!(!one("services:\n  s:\n    image: x\n    x-virtkit: { cpus: 2 }\n").nested);
        // the YAML bool and the ${VAR} string spelling reach the same parse
        assert!(one("services:\n  s:\n    image: x\n    x-virtkit: { nested: true }\n").nested);
        assert!(!one("services:\n  s:\n    image: x\n    x-virtkit: { nested: false }\n").nested);
        // every spelling YAML itself reads as a bool, plus the quoted string form
        assert!(one("services:\n  s:\n    image: x\n    x-virtkit: { nested: True }\n").nested);
        assert!(one("services:\n  s:\n    image: x\n    x-virtkit: { nested: TRUE }\n").nested);
        assert!(one("services:\n  s:\n    image: x\n    x-virtkit: { nested: \"true\" }\n").nested);
        // ${VAR} arrives as a string, so it must accept the same spellings
        for value in ["true", "True"] {
            let u = super::parse(
                "services:\n  s:\n    image: x\n    x-virtkit:\n      nested: ${N}\n",
                Path::new("/b"),
                &vars(&[("N", value)]),
                None,
            )
            .unwrap()
            .pop()
            .unwrap();
            assert!(u.nested, "${{N}}={value:?} should read as nested");
        }
        // a null value is an unset key, not a bad one: `Option` reads it as absent
        assert!(!one("services:\n  s:\n    image: x\n    x-virtkit: { nested: }\n").nested);
        // anything else fails the load, not a later boot
        for marker in ["{ nested: yes }", "{ nested: 1 }", "{ nested: maybe }"] {
            assert!(
                parse(
                    &format!("services:\n  s:\n    image: x\n    x-virtkit: {marker}\n"),
                    Path::new("/b")
                )
                .is_err(),
                "{marker} should be rejected"
            );
        }
    }

    #[test]
    fn x_virtkit_tap_parses_the_run_flags_spec() {
        assert_eq!(one("services:\n  s:\n    image: x\n").tap, None);
        let u = one(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      tap: { name: vkdev0, \
             mac: BC:24:11:00:27:D9, ip: 10.10.132.201/23, gw: 10.10.132.1, \
             dns: [10.10.0.53] }\n",
        );
        let tap = u.tap.expect("tap declared");
        assert_eq!(
            (tap.tap.as_str(), tap.mac.as_str()),
            ("vkdev0", "bc:24:11:00:27:d9")
        );
        assert_eq!(
            tap.addr,
            Some((
                "10.10.132.201".parse().unwrap(),
                23,
                "10.10.132.1".parse().unwrap(),
                vec!["10.10.0.53".parse().unwrap()]
            ))
        );
        // name alone: DHCP on a derived MAC
        let u = one("services:\n  s:\n    image: x\n    x-virtkit: { tap: { name: t0 } }\n");
        assert_eq!(u.tap.unwrap().addr, None);
        for marker in [
            "{ tap: { mac: 02:00:00:00:00:01 } }",
            "{ tap: { name: t0, ip: 10.0.0.2/24 } }",
            "{ tap: { name: t0, ip: 10.0.0.2/24, gw: nope } }",
            "{ tap: { name: t0, bridge: vmbr0 } }",
        ] {
            let err = parse(
                &format!("services:\n  s:\n    image: x\n    x-virtkit: {marker}\n"),
                Path::new("/b"),
            );
            assert!(err.is_err(), "{marker} should be rejected");
        }
    }

    #[test]
    fn x_virtkit_nics_counts_the_interfaces() {
        // absent = one NIC: an unmarked service keeps eth0 alone
        assert_eq!(one("services:\n  s:\n    image: x\n").nics, 1);
        assert_eq!(
            one("services:\n  s:\n    image: x\n    x-virtkit: { cpus: 2 }\n").nics,
            1
        );
        assert_eq!(
            one("services:\n  s:\n    image: x\n    x-virtkit: { nics: 3 }\n").nics,
            3
        );
        // a null value is an unset key, not a bad one
        assert_eq!(
            one("services:\n  s:\n    image: x\n    x-virtkit: { nics: }\n").nics,
            1
        );
        // ${VAR} arrives as a string, so it must reach the same parse as the YAML int
        let u = super::parse(
            "services:\n  s:\n    image: x\n    x-virtkit:\n      nics: ${N}\n",
            Path::new("/b"),
            &vars(&[("N", "2")]),
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(u.nics, 2);
        // zero, a non-count and anything past the cap fail the load, not a later boot
        for marker in [
            "{ nics: 0 }",
            "{ nics: -1 }",
            "{ nics: many }",
            "{ nics: 99 }",
        ] {
            assert!(
                parse(
                    &format!("services:\n  s:\n    image: x\n    x-virtkit: {marker}\n"),
                    Path::new("/b")
                )
                .is_err(),
                "{marker} should be rejected"
            );
        }
    }

    #[test]
    fn shell_words_honors_quotes() {
        assert_eq!(
            shell_words("redis-server '/etc/my conf' --x \"a b\"").unwrap(),
            ["redis-server", "/etc/my conf", "--x", "a b"]
        );
        assert!(shell_words("broken 'quote").is_err());
        assert_eq!(shell_words("  ").unwrap(), Vec::<String>::new());
        // backslash escapes a space outside quotes and a quote inside double quotes;
        // it is literal inside single quotes; a dangling backslash errors.
        assert_eq!(
            shell_words(r#"a\ b "c\"d" 'e\f'"#).unwrap(),
            ["a b", "c\"d", "e\\f"]
        );
        assert!(shell_words(r"trailing\").is_err());
    }

    #[test]
    fn service_names_must_be_dns_safe() {
        assert!(parse("services:\n  My_Svc:\n    image: x\n", Path::new("/b")).is_err());
        // leading/trailing hyphens and over-long names are rejected
        assert!(parse("services:\n  -svc:\n    image: x\n", Path::new("/b")).is_err());
        assert!(parse("services:\n  svc-:\n    image: x\n", Path::new("/b")).is_err());
        assert!(!is_dns_label(&"a".repeat(64)));
        assert!(is_dns_label("web-1"));
    }

    #[test]
    fn hostname_override_must_be_dns_safe() {
        // a valid override is taken verbatim
        assert_eq!(
            one("services:\n  db:\n    image: x\n    hostname: primary-db\n").hostname,
            "primary-db"
        );
        // one that could break out of `--host <name>=<ip>` / the guest cmdline is rejected
        assert!(
            parse(
                "services:\n  db:\n    image: x\n    hostname: bad=host\n",
                Path::new("/b")
            )
            .is_err()
        );
    }

    // A resolver over a fixed set of vars, for the interpolation tests.
    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name: &str| map.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    #[test]
    fn interpolation_forms() {
        let r = vars(&[("HOST", "/home/x"), ("EMPTY", "")]);
        // braced, bare, and default (used when unset OR empty), plus $$ escape.
        assert_eq!(interpolate("${HOST}/repo", &r).unwrap(), "/home/x/repo");
        assert_eq!(interpolate("$HOST:/g", &r).unwrap(), "/home/x:/g");
        assert_eq!(interpolate("${MISSING:-def}", &r).unwrap(), "def");
        assert_eq!(interpolate("${EMPTY:-def}", &r).unwrap(), "def");
        assert_eq!(interpolate("${HOST:-def}", &r).unwrap(), "/home/x");
        assert_eq!(interpolate("price is $$5", &r).unwrap(), "price is $5");
        // a lone '$' not starting a reference is kept verbatim.
        assert_eq!(interpolate("a $ b", &r).unwrap(), "a $ b");
    }

    #[test]
    fn interpolation_unset_is_hard_error() {
        let r = vars(&[("SET", "1"), ("EMPTY", "")]);
        assert!(interpolate("${MISSING}", &r).is_err());
        assert!(interpolate("$MISSING", &r).is_err());
        // set-but-empty is treated as unset (no default => error)
        assert!(interpolate("${EMPTY}", &r).is_err());
        assert!(interpolate("${UNTERMINATED", &r).is_err());
        // a set var still resolves
        assert_eq!(interpolate("${SET}", &r).unwrap(), "1");
        // unsupported docker modifiers are a bad reference, not silently accepted
        assert!(interpolate("${SET:?err}", &r).is_err());
        assert!(interpolate("${SET:+alt}", &r).is_err());
        assert!(interpolate("${SET-def}", &r).is_err());
    }

    #[test]
    fn interpolation_default_is_literal_not_nested() {
        // a `:-default` is taken verbatim: the inner `${B}` is not re-interpolated,
        // so it ends at the first `}` and the trailing `}` is kept literally.
        let r = vars(&[]);
        assert_eq!(interpolate("${A:-${B}}", &r).unwrap(), "${B}");
    }

    // Use the existing test binary because `${VK_SELF}` refuses missing files.
    fn builtins(workspace: &str, state_dir: Option<&str>) -> Builtins {
        Builtins {
            workspace: PathBuf::from(workspace),
            state_dir: state_dir.map(PathBuf::from),
            vk_self: std::env::current_exe().unwrap(),
            uid: 1000,
            gid: 1001,
            persist_anchor: None,
            volumes: None,
        }
    }

    #[test]
    fn a_durable_anchor_moves_the_backings_out_of_the_compose_tree() {
        let yaml = "services:\n  db:\n    image: pg\n    x-virtkit:\n      persist_root: true\n    \
                    volumes:\n      - ./data:/var/lib/pgsql:overlay,persist\n";
        // No anchor: beside the compose file, under its `.virtkit/`.
        let none = super::parse(yaml, Path::new("/proj/.virtkit"), &|_| None, None)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            none.persist_root_backing.as_deref(),
            Some(Path::new("/proj/.virtkit/roots/db.qcow2"))
        );
        assert_eq!(
            none.volumes[0].persist_backing.as_deref().unwrap().parent(),
            Some(Path::new("/proj/.virtkit/overlays/db"))
        );
        // Plain `vk run` supplies builtins without `persist_anchor`: the same `.virtkit/`
        // fallback as no builtins.
        let unanchored = super::parse(
            yaml,
            Path::new("/proj/.virtkit"),
            &|_| None,
            Some(&builtins("/proj", Some("/state"))),
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(
            unanchored.persist_root_backing.as_deref(),
            Some(Path::new("/proj/.virtkit/roots/db.qcow2"))
        );
        assert_eq!(
            unanchored.volumes[0]
                .persist_backing
                .as_deref()
                .unwrap()
                .parent(),
            Some(Path::new("/proj/.virtkit/overlays/db"))
        );
        // A durable anchor takes both, out of the workspace entirely, with no `.virtkit` segment.
        let mut b = builtins("/proj", Some("/state"));
        b.persist_anchor = Some(PathBuf::from("/state"));
        let anchored = super::parse(yaml, Path::new("/proj/.virtkit"), &|_| None, Some(&b))
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            anchored.persist_root_backing.as_deref(),
            Some(Path::new("/state/roots/db.qcow2"))
        );
        assert_eq!(
            anchored.volumes[0]
                .persist_backing
                .as_deref()
                .unwrap()
                .parent(),
            Some(Path::new("/state/overlays/db"))
        );
    }

    /// The shipped example is the reference readers copy from, and the parser rejects any
    /// key it does not know — so the sample is parsed here, and a key the parser drops or a
    /// feature the sample misuses fails the build rather than misleading a reader.
    #[test]
    fn the_shipped_example_compose_file_parses() {
        let yaml = include_str!("../../examples/compose.yaml");
        let units = super::parse(
            yaml,
            Path::new("/proj"),
            &|_| None,
            Some(&builtins("/ws", Some("/state"))),
        )
        .unwrap();
        let by_name = |n: &str| units.iter().find(|u| u.name == n).unwrap();
        assert_eq!(units.len(), 5);

        let app = by_name("app");
        assert_eq!(app.hostname, "appliance");
        assert_eq!(app.init, crate::fullvm::InitSource::Image);
        assert_eq!(app.kernel, crate::fullvm::KernelSource::IMAGE);
        assert_eq!((app.cpus, app.nics), (Some(4), 2));
        assert_eq!(
            app.login_env,
            Some(vk_core::runcfg::LoginEnv::Names(vec!["LANG".into()]))
        );
        assert_eq!(
            app.persist_root_backing.as_deref(),
            Some(Path::new("/proj/.virtkit/roots/app.qcow2"))
        );
        assert!(app.smbios.is_some());
        assert_eq!(app.depends_on, ["db", "cache"]);
        assert_eq!(app.mem.as_deref(), Some("4G"));
        // The optional bind's source is absent, so only the `ro` config bind remains.
        assert_eq!(app.volumes.len(), 1);
        // The build block: context + both dockerfiles anchored on the compose dir, the target,
        // args (bare `$VK_UID` and braced `${VK_GID}` both resolved from the builtins), and the
        // named additional context.
        match &app.source {
            Source::Build {
                context,
                dockerfiles,
                target,
                args,
                build_contexts,
            } => {
                assert_eq!(context, Path::new("/proj/./app"));
                assert_eq!(
                    dockerfiles,
                    &[
                        PathBuf::from("/proj/./app/Dockerfile"),
                        PathBuf::from("/proj/./app/Dockerfile.dev"),
                    ]
                );
                assert_eq!(target.as_deref(), Some("runtime"));
                // `$VK_UID` (bare) → 1000 and `${VK_GID}` (braced) → 1001, both from the builtins.
                assert!(args.contains(&("UID".to_string(), "1000".to_string())));
                assert!(args.contains(&("GID".to_string(), "1001".to_string())));
                assert_eq!(build_contexts.len(), 1);
                assert_eq!(build_contexts[0].0, "assets");
            }
            other => panic!("app must be a build, got {other:?}"),
        }

        let db = by_name("db");
        assert!(db.volumes[0].disk);
        assert_eq!(db.volumes[0].disk_size_mib, Some(20 * 1024));
        assert_eq!(db.user.as_deref(), Some("postgres"));
        assert_eq!(db.mem.as_deref(), Some("2G"));
        assert_eq!(db.env_files.len(), 2);
        assert!(!db.env_files[1].1, "db.local.env is optional");
        assert!(
            db.environment
                .contains(&("POSTGRES_DB".to_string(), "appliance".to_string()))
        );
        assert!(
            db.environment
                .contains(&("PGDATA".to_string(), "/var/lib/postgresql/data".to_string()))
        );

        // The project's own named volume, kept beside the file with no durable state dir.
        let cache = &by_name("cache").volumes[0];
        assert!(cache.disk && cache.named.is_some());
        assert_eq!(
            cache.host,
            Path::new("/proj/.virtkit/volumes/cachedata.qcow2")
        );
        assert_eq!(cache.disk_size_mib, Some(1024));
        // `${CACHE_MEM:-256mb}` took its default: nothing resolved it.
        assert!(
            by_name("cache")
                .command
                .as_ref()
                .unwrap()
                .contains(&"256mb".to_string())
        );

        let builder = by_name("builder");
        assert!(builder.nested);
        assert_eq!(
            (builder.cpus, builder.mem.as_deref()),
            (Some(8), Some("8G"))
        );
        // The list forms: an explicit entrypoint (which also drops the image's cmd) plus a command.
        assert_eq!(
            builder.entrypoint,
            Some(vec!["/bin/sh".to_string(), "-c".to_string()])
        );
        assert_eq!(
            builder.command,
            Some(vec!["vk build -f Dockerfile".to_string()])
        );
        assert!(
            builder.volumes[0].is_file,
            "${{VK_SELF}} is a single-file bind"
        );
        let cache = builder
            .volumes
            .iter()
            .find(|v| v.guest == "/root/.cache")
            .unwrap();
        assert!(cache.overlay && cache.persist && cache.persist_backing.is_some());
        assert_eq!(cache.disk_size_mib, Some(10 * 1024));
        // A plain (RAM) overlay, and a default `rw` bind whose writes reach the host.
        let ws = builder
            .volumes
            .iter()
            .find(|v| v.guest == "/workspace")
            .unwrap();
        assert!(ws.overlay && !ws.persist);
        let out = builder.volumes.iter().find(|v| v.guest == "/out").unwrap();
        assert!(!out.overlay && !out.read_only && !out.disk);

        let shell = by_name("shell");
        assert_eq!(shell.profiles, ["tools"]);
        assert_eq!(shell.depends_on, ["db"]);
    }

    #[test]
    fn builtins_answer_the_reserved_names() {
        let b = builtins("/repo", Some("/state/repo"));
        let r = vars(&[]);
        let go = |t: &str| super::interpolate(t, &r, Some(&b)).unwrap();
        assert_eq!(go("${VK_WORKSPACE}:/workdir"), "/repo:/workdir");
        assert_eq!(go("$VK_STATE_DIR/vscode"), "/state/repo/vscode");
        let me = b.vk_self.to_str().unwrap();
        assert_eq!(
            go("${VK_SELF}:/usr/local/bin/vk:ro"),
            format!("{me}:/usr/local/bin/vk:ro")
        );
        assert_eq!(go("${VK_UID}:${VK_GID}"), "1000:1001");
    }

    #[test]
    fn a_vk_that_is_no_longer_there_is_refused() {
        // A self-update can leave `current_exe` pointing at a path that no longer opens.
        let mut b = builtins("/repo", None);
        b.vk_self = PathBuf::from("/nonexistent/vk (deleted)");
        let err = super::interpolate("${VK_SELF}", &vars(&[]), Some(&b))
            .unwrap_err()
            .to_string();
        assert!(err.contains("was replaced or removed"), "{err}");
    }

    #[test]
    fn the_vk_namespace_never_falls_back_to_the_environment() {
        // Withheld builtins never fall through to a resolver that could expose runner paths.
        let r = vars(&[("VK_WORKSPACE", "/runner/secrets")]);
        assert!(super::interpolate("${VK_WORKSPACE}", &r, None).is_err());
        assert!(super::interpolate("$VK_WORKSPACE", &r, None).is_err());
        // Supplied: the builtin wins over the same name in the environment.
        let b = builtins("/repo", None);
        assert_eq!(
            super::interpolate("${VK_WORKSPACE}", &r, Some(&b)).unwrap(),
            "/repo"
        );
        // Only an exact `VK_` prefix is reserved; the lowercase spelling is an ordinary
        // variable and still comes from the resolver.
        let lower = vars(&[("vk_workspace", "/elsewhere")]);
        assert_eq!(
            super::interpolate("${vk_workspace}", &lower, Some(&b)).unwrap(),
            "/elsewhere"
        );
    }

    #[test]
    fn a_builtin_takes_no_default() {
        // A builtin is supplied or rejected, so a default can never apply.
        let b = builtins("/repo", Some("/state"));
        let r = vars(&[]);
        for text in ["${VK_WORKSPACE:-/fallback}", "${VK_STATE_DIR:-/tmp/x}"] {
            let err = super::interpolate(text, &r, Some(&b))
                .unwrap_err()
                .to_string();
            assert!(err.contains("takes no `:-default`"), "{text}: {err}");
        }
        // The colon-less form is a bad reference wherever it appears, builtin or not.
        assert!(super::interpolate("${VK_WORKSPACE-/x}", &r, Some(&b)).is_err());
    }

    #[test]
    fn the_reserved_prefix_survives_the_lexer_edges() {
        let b = builtins("/repo", Some("/state"));
        let r = vars(&[]);
        let go = |t: &str| super::interpolate(t, &r, Some(&b));
        // `$$` escapes before any name is read, so this is a literal, not a reference.
        assert_eq!(go("$$VK_WORKSPACE").unwrap(), "$VK_WORKSPACE");
        // Unbraced numeric builtins, and one immediately followed by a non-name character.
        assert_eq!(go("$VK_UID:$VK_GID").unwrap(), "1000:1001");
        // A bare prefix is an unknown reserved name, not an empty reference.
        assert!(go("${VK_}").is_err());
        assert!(go("${}").is_err());
        assert!(go("${VK_WORKSPACE").is_err());
    }

    #[test]
    fn an_unknown_reserved_name_is_reported_against_the_builtins() {
        let b = builtins("/repo", Some("/state"));
        let err = super::interpolate("${VK_WORKSPCE}", &vars(&[]), Some(&b))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("VK_WORKSPACE"),
            "should list the builtins: {err}"
        );
    }

    #[test]
    fn a_builtin_path_that_breaks_the_volume_syntax_is_refused() {
        // Volume parsing treats a colon as a field separator and a newline as another bind.
        let r = vars(&[]);
        for bad in ["/re:po", "/re\npo", " /repo", "/repo "] {
            let b = builtins(bad, None);
            assert!(
                super::interpolate("${VK_WORKSPACE}:/workdir", &r, Some(&b)).is_err(),
                "{bad:?} should be refused"
            );
        }
        // Interior whitespace survives a volume entry intact, so it stays allowed.
        let b = builtins("/re po", None);
        assert_eq!(
            super::interpolate("${VK_WORKSPACE}:/workdir", &r, Some(&b)).unwrap(),
            "/re po:/workdir"
        );
    }

    #[test]
    fn a_state_dir_reference_needs_a_run_to_have_one() {
        // A prebuild without --state-dir must not invent a path that differs from the boot.
        let b = builtins("/repo", None);
        let err = super::interpolate("${VK_STATE_DIR}", &vars(&[]), Some(&b))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--state-dir"), "should name the flag: {err}");
    }

    // Removes its directory on drop, so a panicking assertion cannot leak it.
    struct TmpDir(PathBuf);
    impl Drop for TmpDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn dotenv_parsing() {
        let dir = std::env::temp_dir().join(format!("vk-dotenv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TmpDir(dir.clone());
        std::fs::write(
            dir.join(".env"),
            "# a comment\n\nexport A=1\nB = two words\nC=\nD='quoted'\n",
        )
        .unwrap();
        let v = load_dotenv(&dir).unwrap();
        assert_eq!(v.iter().find(|(k, _)| k == "A").unwrap().1, "1");
        // value is taken raw after the first '='; key is trimmed, `export ` stripped
        assert_eq!(v.iter().find(|(k, _)| k == "B").unwrap().1, " two words");
        assert_eq!(v.iter().find(|(k, _)| k == "C").unwrap().1, "");
        // one matching pair of quotes is stripped (strip_env_quotes)
        assert_eq!(v.iter().find(|(k, _)| k == "D").unwrap().1, "quoted");
        // a missing .env is empty, not an error
        assert!(load_dotenv(Path::new("/no/such/dir")).unwrap().is_empty());
    }

    #[test]
    fn interpolation_covers_all_fields() {
        let r = vars(&[
            ("IMG", "redis:7"),
            ("H", "srv"),
            ("WHO", "redis"),
            ("PORT", "6390"),
        ]);
        let u = super::parse(
            "services:\n  redis:\n    image: ${IMG}\n    hostname: ${H}\n    user: ${WHO}\n\
             \x20   environment:\n      PORT: ${PORT}\n    command: redis-server --port ${PORT}\n",
            Path::new("/base"),
            &r,
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        assert!(matches!(&u.source, Source::Image(i) if i == "redis:7"));
        assert_eq!(u.hostname, "srv");
        assert_eq!(u.user.as_deref(), Some("redis"));
        assert_eq!(u.environment, [("PORT".to_string(), "6390".to_string())]);
        assert_eq!(u.command.unwrap(), ["redis-server", "--port", "6390"]);
    }

    #[test]
    fn volume_list_injected_from_one_variable() {
        let yaml = "services:\n  dev:\n    image: x\n    volumes:\n\
                    \x20     - ${WABDIR}:/workdir\n      - ${EXTRA:-}\n";
        // EXTRA expands to two newline-separated specs → one entry becomes two binds.
        let r = vars(&[("WABDIR", "/repo"), ("EXTRA", "/a:/x\n/b:/y:ro")]);
        let u = super::parse(yaml, Path::new("/base"), &r, None)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(u.volumes.len(), 3);
        assert_eq!(u.volumes[0].guest, "/workdir");
        assert_eq!(u.volumes[1].host, Path::new("/a"));
        assert_eq!(u.volumes[2].guest, "/y");
        assert!(u.volumes[2].read_only);

        // an unset list variable (via :-) contributes zero binds, not an error.
        let r2 = vars(&[("WABDIR", "/repo")]);
        let u2 = super::parse(yaml, Path::new("/base"), &r2, None)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(u2.volumes.len(), 1);
    }

    #[test]
    fn load_text_returns_the_text_it_parsed() {
        let dir = std::env::temp_dir().join(format!("vk-loadtext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let text = "# kept as written\nservices:\n  app:\n    image: debian\n";
        std::fs::write(dir.join("compose.yml"), text).unwrap();
        let (units, read) = load_text(&dir.join("compose.yml"), None).unwrap();
        assert_eq!(read, text);
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].name, "app");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_with_env_uses_the_supplied_resolver_over_dotenv() {
        // The executor passes a resolver restricted to job variables; `load_with_env` must
        // interpolate from it (layered over the sibling `.env`, ambient winning) rather than
        // the process environment.
        let dir = std::env::temp_dir().join(format!("vk-loadenv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("compose.yml"),
            "services:\n  app:\n    image: ${AMBIENT}/img:${FROM_DOTENV}\n",
        )
        .unwrap();
        std::fs::write(dir.join(".env"), "FROM_DOTENV=v1\nAMBIENT=dotenv-loses\n").unwrap();

        let ambient = |name: &str| (name == "AMBIENT").then(|| "reg".to_string());
        let units = load_with_env(&dir.join("compose.yml"), &ambient, None).unwrap();
        match &units[0].source {
            // AMBIENT came from the resolver (winning over .env), FROM_DOTENV from .env.
            Source::Image(img) => assert_eq!(img, "reg/img:v1"),
            other => panic!("expected an image source, got {other:?}"),
        }

        // A variable the resolver does not provide and `.env` lacks is a hard error — it is
        // NOT silently pulled from the process environment.
        std::fs::write(
            dir.join("compose.yml"),
            "services:\n  app:\n    image: img:${PATH}\n",
        )
        .unwrap();
        assert!(load_with_env(&dir.join("compose.yml"), &|_| None, None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reserved_name_defined_outside_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-reserved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TmpDir(dir.clone());
        let file = dir.join("compose.yml");
        std::fs::write(
            &file,
            "services:\n  app:\n    image: x\n    volumes:\n      - ${VK_WORKSPACE}:/workdir\n",
        )
        .unwrap();
        let b = builtins("/repo", None);

        // Baseline: the builtin alone resolves the file.
        let units = load_with_env(&file, &|_| None, Some(&b)).unwrap();
        assert_eq!(units[0].volumes[0].host, Path::new("/repo"));

        // Where the builtins are supplied, defining the same name outside is a hard error
        // rather than one of the two values silently winning: from the environment …
        let ambient = |name: &str| (name == "VK_WORKSPACE").then(|| "/elsewhere".to_string());
        assert!(load_with_env(&file, &ambient, Some(&b)).is_err());

        // … and from the sibling .env.
        std::fs::write(dir.join(".env"), "VK_STATE_DIR=/elsewhere\n").unwrap();
        let err = load_with_env(&file, &|_| None, Some(&b))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(".env"),
            "should name where it came from: {err}"
        );

        // Withheld builtins cannot collide, so an unused definition remains valid.
        let plain = dir.join("plain.yml");
        std::fs::write(&plain, "services:\n  app:\n    image: x\n").unwrap();
        assert!(load_with_env(&plain, &ambient, None).is_ok());

        // Definitions reserve only builtin names, not the entire `VK_` prefix.
        std::fs::write(dir.join(".env"), "VK_DEV_CPUS=4\n").unwrap();
        assert!(load_with_env(&plain, &|_| None, Some(&b)).is_ok());
    }

    #[test]
    fn resolve_rejects_a_workspace_that_is_not_a_directory() {
        let err = Builtins::resolve(Some(Path::new("/nonexistent/tree")), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[test]
    fn a_path_resolves_the_same_before_and_after_it_exists() {
        // Build resolves the path before creation and run after creation; both must produce
        // the same cache key.
        let dir = std::env::temp_dir().join(format!("vk-absolute-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TmpDir(dir.clone());

        let target = dir.join("state");
        let before = super::absolute(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        let after = super::absolute(&target).unwrap();
        assert_eq!(before, after);

        // Lexical noise also normalizes consistently before and after creation.
        let noisy = dir.join("./sub/../state");
        assert_eq!(super::absolute(&noisy).unwrap(), after);
        std::fs::remove_dir(&target).unwrap();
        assert_eq!(super::absolute(&noisy).unwrap(), after);
    }

    // The terminator is the first *unescaped* occurrence of the opening quote, not
    // just the value's last byte — so an embedded, escaped delimiter (`\'`/`\"`)
    // unescapes to a literal quote instead of ending the value early, matching
    // compose-go's own scanner; a backslash before anything else round-trips as-is.
    #[test]
    fn strip_env_quotes_unescapes_an_embedded_delimiter() {
        assert_eq!(strip_env_quotes(r"'it\'s here'").as_ref(), "it's here");
        assert_eq!(strip_env_quotes(r#""say \"hi\"""#).as_ref(), r#"say "hi""#);
        // a backslash not immediately before the quote char is kept literal
        assert_eq!(
            strip_env_quotes(r"'C:\Users\foo'").as_ref(),
            r"C:\Users\foo"
        );
        // content trailing the close, or no terminator at all: left fully raw
        assert_eq!(strip_env_quotes("'abc'def").as_ref(), "'abc'def");
        assert_eq!(
            strip_env_quotes(r"'unterminated\").as_ref(),
            r"'unterminated\"
        );
        assert_eq!(strip_env_quotes("''").as_ref(), "");
    }
}
