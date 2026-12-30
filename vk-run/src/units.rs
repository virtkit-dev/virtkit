//! Service-unit provisioning and boot — the machinery shared by every consumer of
//! compose-declared service microVMs: `vk run --compose` (foreground owner)
//! and the GitLab executor's job supervisor (ephemeral, one detached owner per job).
//!
//! A unit is a byte-clean image (built from its `build:` stage or pulled from its
//! `image:` ref — see `ensure.rs`) plus its merged runtime config. Booting one is a
//! throwaway CoW overlay over the ext4, the agent + config riding a per-boot
//! initramfs (`rdinit=/init VIRTKIT_PIVOT=/dev/vda VIRTKIT_MODE=service`), attached
//! to the owner's switch over vsock. All children are spawned *tied* (PDEATHSIG):
//! whichever process owns a unit takes it down by dying, however rudely.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Child;

use anyhow::{Context, Result, bail};
use vk_core::runcfg::RunConfig;

use crate::config::Config;

/// One service unit, ready to boot: its ensured clean image, its address on the
/// owner's LAN, and the merged runtime config rendered into the boot initramfs on
/// every start.
pub struct Provisioned {
    pub name: String,
    pub hostname: String,
    /// The unit's clean image. For a `build:` unit this is only the address its stage
    /// fingerprint predicts — the service manager replaces it with the entry the on-demand
    /// build settles on at first start (`ensure_unit_build_sync`). The CI executor carries no
    /// prediction here at all: it takes the entry from its build, because the stage key it
    /// would recompute need not be the one prepare's build used (`vm::plan_services`).
    pub ext4: PathBuf,
    /// For a Windows bundle, the directories held for the chunk views its disks stand on.
    pub chunk_dirs: vk_ro_img::ChunkDirs,
    /// static address, `ip/prefix`
    pub ip: String,
    /// the same address without the prefix, for deriving the MAC / DHCP reservation.
    pub addr: Ipv4Addr,
    /// Prefix from [`Self::ip`], shared by every NIC on the LAN.
    pub prefix: u8,
    pub config: RunConfig,
    pub volumes: Vec<crate::compose::Volume>,
    /// Who runs as PID 1 in this unit's guest (its compose `x-virtkit.init`): the
    /// vk-agent (`Default`, today's service medium), the image's own `/sbin/init`
    /// (`Image`) or its ENTRYPOINT+CMD (`Entrypoint`) — the latter two via the preinit
    /// handoff. Uniform with the primary path.
    pub init: crate::run::InitSource,
    /// Which kernel this unit boots on (its compose `x-virtkit.kernel`): the pinned
    /// kernel (`Default`), a kernel in its own image or another + that release's modules from
    /// the same image (`Image`), or an explicit file (`Path`). Uniform with the primary path.
    pub kernel: crate::run::KernelSource,
    /// The image `kernel` takes the kernel and its modules from when it names one (`from`),
    /// resolved like the unit's own image: see [`kernel_image`]. `None` otherwise.
    pub kernel_image: Option<PathBuf>,
    /// The references on `ext4` and `kernel_image` that [`provision`] resolved, held while the
    /// unit is declared: nothing pulls them again for a later start. The CI executor keeps those
    /// of its services itself.
    pub guards: Vec<crate::cachelock::Guard>,
    /// Extra guest kernel arguments (its compose `x-virtkit.kernel_args`), appended after vk's
    /// own. Uniform with the primary path.
    pub kernel_args: Vec<String>,
    /// How `/` is mounted when `init: image` hands PID 1 over (its compose `x-virtkit.root`).
    /// Uniform with the primary path.
    pub root: crate::run::RootMode,
    /// This service's own egress filter, from `MICROVM_EGRESS_ALLOW_IP` / `_ALLOW_NAME` in its
    /// `variables:`. `None` = the key was absent (the job's filter alone holds it); `Some`
    /// (incl. an empty string = deny that dimension) = a restricted per-service allowlist,
    /// which the switch checks after the job's. See vm.rs `spawn_switch`.
    pub egress_allow_ip_req: Option<String>,
    pub egress_allow_name_req: Option<String>,
    /// Guest vCPUs / RAM (its compose `x-virtkit.cpus`/`.mem`, possibly overridden by
    /// the owner). The executor caps these values at the host's `[executor.vm] max_*`
    /// ceilings before provisioning. `None` uses [`DEFAULT_CPUS`]/[`DEFAULT_MEM`] for
    /// containers. Bundles use `vm.json`, then the `bundle::service` defaults.
    pub cpus: Option<u32>,
    pub mem: Option<String>,
    /// How the guest trims idle file cache (its compose `x-virtkit.reclaim`, else the
    /// consumer's default filled in before provisioning); `None` trims as `auto` does, but
    /// does not size a bundle's balloon.
    pub reclaim: Option<vk_core::reclaim::Policy>,
    /// The DAX window this service's virtio-fs shares get (its compose `x-virtkit.dax`,
    /// else the consumer's default filled in before provisioning); `None` = the default
    /// window.
    pub dax: Option<crate::vmm::Dax>,
    /// Whether this service's guest gets VMX/SVM and so a `/dev/kvm` of its own (its
    /// compose `x-virtkit.nested`). Uniform with the primary path.
    pub nested: bool,
    /// Host USB devices this service's guest takes over (its compose `x-virtkit.usb`), as
    /// written there. Uniform with the primary path.
    pub usb: Vec<String>,
    /// Addresses of this service's NICs after eth0 (its compose `x-virtkit.nics`), in
    /// interface order — eth1 first. Empty for the one-NIC default. The owner allocates
    /// them from the LAN's static region ([`ExtraNics`]) because they have to be unique
    /// across every guest on it, not just within this one.
    pub extra_ips: Vec<Ipv4Addr>,
    /// Where this unit's `/` persists (its compose `x-virtkit.persist_root`): `Some` = a
    /// standalone qcow2 kept across restart and down/up, `None` = a throwaway CoW over `ext4`
    /// every start. Uniform with the primary path.
    pub persist_root_backing: Option<PathBuf>,
    /// The service's `x-virtkit.smbios` settings apply just as they do for the primary VM.
    pub smbios: Option<crate::compose::Smbios>,
    /// `x-virtkit.display` overrides the bundle's display. `None` inherits the bundle setting.
    pub display: Option<Option<crate::uefi::Display>>,
    /// Compose overrides for `x-virtkit.cdroms` and `x-virtkit.boot`. Each absent setting
    /// inherits the corresponding value from the bundle. An empty `cdroms` list also selects
    /// disk boot when `boot` is absent.
    pub cdroms: Option<Vec<PathBuf>>,
    pub boot: Option<crate::uefi::Boot>,
    /// eth0 on a host tap (its compose `x-virtkit.tap`); the switch ports then follow as eth1
    /// upward. Uniform with the primary path.
    pub tap: Option<crate::net::TapNet>,
    /// The LAN's names (name, ip) a `tap` guest pins in `/etc/hosts`, its resolver being the
    /// tap LAN's rather than the switch's. Filled in once the whole LAN is planned.
    pub tap_hosts: Vec<(String, String)>,
}

/// Where a unit sits on the owner's LAN: the subnet's gateway and prefix, the address slot
/// that decides its eth0, and the addresses of its NICs after eth0 (empty for the one-NIC
/// default). Grouped because every provisioning path passes the four together, and because
/// eth0's address and the extra ones must come from one consistent layout of the subnet.
pub struct Siting {
    pub gateway: Ipv4Addr,
    pub prefix: u8,
    pub slot: u32,
    pub extra_ips: Vec<Ipv4Addr>,
}

/// What a service guest gets when its unit declares no size — the shape every
/// service booted at before sizing existed. Also `vk run`'s primary default.
pub const DEFAULT_CPUS: u32 = 2;
pub const DEFAULT_MEM: &str = "1G";

/// Read a service's egress override var from its `variables:` (`unit.environment`). Unlike a
/// job-level variable, a *present but empty* value is meaningful — it denies that dimension
/// (an empty allowlist) — so it is kept, not filtered; only an absent key yields `None`.
pub fn service_egress_req(env: &[(String, String)], key: &str) -> Option<String> {
    env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// The builder wiring for `build:` units, shared across a consumer's units (each
/// unit brings its own Dockerfiles/args on top). All paths are resolved — the agent
/// in particular may be a held memfd path.
pub struct BuildOpts {
    /// ARG overrides applied to every `build:` unit (compose `args:` add per unit)
    pub build_args: Vec<(String, String)>,
    pub kernel: PathBuf,
    pub agent: PathBuf,
    pub cache: crate::build::CacheDest,
    /// The local scope the build tier keeps these builds under
    /// ([`crate::ensure::BuildRecipe::local_scope`]).
    pub local_scope: Option<String>,
    /// Egress policy for the unit build's RUN guests (`[egress.build]` and the job's own);
    /// `BuildNet::All` = unrestricted default.
    pub net: crate::build::BuildNet,
    /// Audit the unit build's RUN egress into the job trace.
    pub audit: bool,
    /// A placed job's egress record, which the unit build's denials and contacts go to.
    pub record: Option<crate::build::EgressRecord>,
    /// [`crate::build::Options::base_registry`].
    pub base_registry: Option<crate::config::Registry>,
}

/// The build recipe + target + stage key for a `build:` unit, shared by the ext4-path
/// helper and the materialize path so both agree on the stage identity: base images on
/// `registry` are asked for with its credential. Errors for an `image:` unit (callers dispatch
/// on the source first).
fn build_recipe(
    unit: &crate::compose::Unit,
    global_build_args: &[(String, String)],
    build: Option<&BuildOpts>,
    registry: Option<&crate::config::Registry>,
) -> Result<(crate::ensure::BuildRecipe, Option<String>, String)> {
    let crate::compose::Source::Build {
        dockerfiles,
        context,
        build_contexts,
        target,
        args,
    } = &unit.source
    else {
        bail!("service {:?} is not a build: unit", unit.name)
    };
    let mut build_args = global_build_args.to_vec();
    build_args.extend(args.iter().cloned());
    // compose semantics: one context for all the service's files.
    let contexts = vec![context.clone(); dockerfiles.len()];
    let key = crate::build::target_stage_key(
        dockerfiles,
        &contexts,
        build_contexts,
        &build_args,
        target.as_deref(),
        registry,
        // Use the service's build egress for `ADD` downloads. A lookup without a build uses cached inputs.
        match build {
            Some(b) => crate::build::Fetch::for_build(b.net.clone(), b.record.as_ref()),
            None => crate::build::Fetch::offline(),
        },
    )?;
    let recipe = crate::ensure::BuildRecipe {
        dockerfiles: dockerfiles.clone(),
        contexts,
        build_contexts: build_contexts.clone(),
        build_args,
        kernel: build.map(|b| b.kernel.clone()),
        agent: build.map(|b| b.agent.clone()),
        // `build = None` never builds, so it reaches no cache.
        cache: build.map_or(crate::build::CacheDest::Off, |b| b.cache.clone()),
        local_scope: build.and_then(|b| b.local_scope.clone()),
        // `build = None` is the ext4-path/fingerprint call that never builds, so the egress
        // default is irrelevant there; the real build passes the job's `[egress.build]` policy.
        net: build
            .map(|b| b.net.clone())
            .unwrap_or(crate::build::BuildNet::All),
        audit: build.is_some_and(|b| b.audit),
        record: build.and_then(|b| b.record.clone()),
        base_registry: registry.cloned(),
        require_cached: false,
    };
    Ok((recipe, target.clone(), key))
}

/// The shared build-tier ext4 path a `build:` unit resolves to, without building it: a pure
/// function of the stage fingerprint, so provisioning can address a unit before (or without)
/// materializing it. `global_build_args` are the run-wide `--build-arg`s the manager also
/// applies; base images on `registry` are asked for with its credential. Errors for an
/// `image:` unit.
pub fn build_unit_ext4(
    state_dir: &Path,
    global_build_args: &[(String, String)],
    unit: &crate::compose::Unit,
    registry: Option<&crate::config::Registry>,
) -> Result<PathBuf> {
    let (_recipe, _target, key) = build_recipe(unit, global_build_args, None, registry)?;
    // `vk run --compose`'s own units: no placed job, so the unscoped tier.
    Ok(crate::ensure::build_tier_dir(state_dir, None, &key).join(crate::ensure::UNIT_IMAGE))
}

/// The content identity of a unit's clean image: the content-addressed cache path it resolves
/// to — the digest-keyed image-tier rootfs for an `image:` unit, the stage-fingerprint-keyed
/// build-tier entry for a `build:` one. This is exactly the `ext4` a sibling boots
/// (`Provisioned::ext4`), so keying a persistent root or overlay upper on it makes the primary
/// reset on the same image changes a sibling does. Pure for a `build:` unit; an `image:` unit
/// resolves through the shared cache (a hit whenever the image has already been fetched).
pub fn unit_image_id(
    cfg: &Config,
    state_dir: &Path,
    global_build_args: &[(String, String)],
    unit: &crate::compose::Unit,
) -> Result<String> {
    let path = match &unit.source {
        crate::compose::Source::Image(image) => {
            let crate::image::ResolvedImage::Disk { rootfs, .. } =
                crate::image::resolve_ref(cfg, state_dir, image)
                    .with_context(|| format!("service {}", unit.name))?;
            rootfs
        }
        crate::compose::Source::Build { .. } => {
            build_unit_ext4(state_dir, global_build_args, unit, cfg.registry.as_ref())?
        }
        crate::compose::Source::Bundle { dir, .. } => dir.clone(),
    };
    Ok(path.to_string_lossy().into_owned())
}

/// Ensure a `build:` unit is materialized in the shared build tier synchronously — the
/// microVM build path never awaits — streaming its build progress to `sink` when set, and
/// return the ext4 it materialized along with its merged runtime config and a held reference
/// on it — the guard [`crate::ensure::ensure_build_tier`] describes, with the same contract.
/// The ext4 is part of the result because the stage fingerprint is settled here:
/// a caller holding the address it predicted earlier (`build_unit_ext4` at provisioning)
/// holds the fingerprint of the context as it stood then, and any edit since keys the build
/// to another entry. This is the on-demand start path (the service manager builds a
/// profiled-down `build:` service the first time it is brought up). Concurrent first-starts
/// of the same stage serialize inside `ensure_build_tier` (a per-stage pull lock), and share
/// the one tier entry. Errors for an `image:` unit: those need the async pull and are
/// materialized up front, not on demand. In cached mode, a missing instruction-cache entry
/// returns [`crate::build::NotCached`] before any instruction runs.
pub fn ensure_unit_build_sync(
    unit: &crate::compose::Unit,
    state_dir: &Path,
    idle: std::time::Duration,
    build: &BuildOpts,
    sink: Option<crate::build::ProgressSink>,
    cached: bool,
) -> Result<(PathBuf, RunConfig, crate::cachelock::Guard)> {
    if let crate::compose::Source::Image(_) | crate::compose::Source::Bundle { .. } = &unit.source {
        anyhow::bail!(
            "on-demand start of the image: service {:?} is not supported — \
             image services are materialized up front",
            unit.name
        );
    }
    let (mut recipe, target, key) = build_recipe(
        unit,
        &build.build_args,
        Some(build),
        build.base_registry.as_ref(),
    )?;
    recipe.require_cached = cached;
    let (dir, guard) = crate::ensure::ensure_build_tier(
        state_dir,
        idle,
        &recipe,
        target.as_deref(),
        &key,
        &unit.name,
        sink,
    )?;
    let image = dir.join(crate::ensure::UNIT_IMAGE);
    let config = read_merged_config(unit, &image)?;
    Ok((image, config, guard))
}

/// Provision one service unit of `vk run --compose` at address `slot`: resolve its clean
/// image to a cache path and merge its runtime config. An `image:` unit resolves through the
/// shared image cache (`image::resolve_ref` — a services image must be generic-disk) and
/// carries its real config. A `build:` unit addresses its shared build-tier ext4 (a pure
/// function of the stage fingerprint) but is not built here — it gets the compose overrides
/// alone as a placeholder until the service manager materializes it on demand and adopts the
/// entry it built, with that image's config. The CI executor resolves each of its services
/// itself, under the job's pipeline scope, and addresses it through [`provisioned`] (see
/// `vm::plan_services`).
pub fn provision(
    cfg: &Config,
    state_dir: &Path,
    global_build_args: &[(String, String)],
    unit: &crate::compose::Unit,
    siting: Siting,
) -> Result<Provisioned> {
    let (kernel_image, kernel_guard) = kernel_image(&unit.kernel, |image| {
        crate::image::resolve_ref(cfg, state_dir, image)
    })
    .with_context(|| format!("service {}", unit.name))?
    .unzip();
    let mut guards = Vec::from_iter(kernel_guard.flatten());
    let (ext4, config) = match &unit.source {
        crate::compose::Source::Image(image) => {
            let crate::image::ResolvedImage::Disk {
                rootfs,
                config,
                guard,
            } = crate::image::resolve_ref(cfg, state_dir, image)
                .with_context(|| format!("service {}", unit.name))?;
            guards.extend(guard);
            (
                rootfs,
                crate::compose::merged_config(&config.unwrap_or_default(), unit),
            )
        }
        crate::compose::Source::Build { .. } => {
            let ext4 = build_unit_ext4(state_dir, global_build_args, unit, cfg.registry.as_ref())?;
            (
                ext4,
                crate::compose::merged_config(&RunConfig::default(), unit),
            )
        }
        // `ext4` is the bundle directory, which `bundle::service` boots.
        crate::compose::Source::Bundle { dir, .. } => (
            dir.clone(),
            crate::compose::merged_config(&RunConfig::default(), unit),
        ),
    };
    let mut prov = provisioned(unit, ext4, config, siting, kernel_image)?;
    prov.guards = guards;
    Ok(prov)
}

/// Resolve `kernel.from` to its ext4 with the caller's service image resolver, using the
/// same authorization and cache, and the reference to hold while it is used. Without `from`,
/// return `None`.
pub fn kernel_image(
    kernel: &crate::run::KernelSource,
    resolve: impl FnOnce(&str) -> Result<crate::image::ResolvedImage>,
) -> Result<Option<(PathBuf, Option<crate::cachelock::Guard>)>> {
    let Some(from) = kernel.from_image() else {
        return Ok(None);
    };
    // Name the image once: some resolvers' errors already start with it.
    let crate::image::ResolvedImage::Disk { rootfs, guard, .. } = resolve(from).map_err(|e| {
        if e.to_string().starts_with(&format!("image {from}")) {
            e.context("kernel")
        } else {
            e.context(format!("kernel image {from}"))
        }
    })?;
    Ok(Some((rootfs, guard)))
}

/// Assign the unit's static address from `slot` and carry its volumes and init/kernel
/// settings into [`Provisioned`]. Local and CI callers supply the resolved service image,
/// merged config and optional kernel image so both use the same addressing rules.
pub fn provisioned(
    unit: &crate::compose::Unit,
    ext4: PathBuf,
    config: RunConfig,
    siting: Siting,
    kernel_image: Option<PathBuf>,
) -> Result<Provisioned> {
    let Siting {
        gateway,
        prefix,
        slot,
        extra_ips,
    } = siting;
    let ip = nth_static_ip(gateway, prefix, slot)?;
    // The owner allocates the extra addresses (they are LAN-wide), so this is the one place
    // that can catch it handing over a different number than the unit asked for.
    let want = unit.nics.saturating_sub(1) as usize;
    if extra_ips.len() != want {
        bail!(
            "service {}: x-virtkit.nics {} needs {want} address(es) after eth0, got {}",
            unit.name,
            unit.nics,
            extra_ips.len()
        );
    }
    Ok(Provisioned {
        name: unit.name.clone(),
        hostname: unit.hostname.clone(),
        ext4,
        chunk_dirs: Default::default(),
        ip: format!("{ip}/{prefix}"),
        addr: ip,
        prefix,
        config,
        volumes: unit.volumes.clone(),
        init: unit.init,
        kernel: unit.kernel.clone(),
        kernel_image,
        guards: Vec::new(),
        kernel_args: unit.kernel_args.clone(),
        root: unit.root,
        egress_allow_ip_req: service_egress_req(&unit.environment, "MICROVM_EGRESS_ALLOW_IP"),
        egress_allow_name_req: service_egress_req(&unit.environment, "MICROVM_EGRESS_ALLOW_NAME"),
        cpus: unit.cpus,
        mem: unit.mem.clone(),
        reclaim: unit.reclaim,
        dax: unit.dax,
        nested: unit.nested,
        usb: unit.usb.clone(),
        extra_ips,
        persist_root_backing: unit.persist_root_backing.clone(),
        smbios: unit.smbios.clone(),
        display: unit.display,
        cdroms: unit.cdroms.clone(),
        boot: unit.boot,
        tap: unit.tap.clone(),
        tap_hosts: Vec::new(),
    })
}

/// The unit's boot config: the image's own defaults (its sidecar, written by the build /
/// pull) layered with the unit's compose overrides.
fn read_merged_config(unit: &crate::compose::Unit, ext4: &Path) -> Result<RunConfig> {
    let image_cfg = crate::build::read_config_sidecar(ext4)?;
    Ok(crate::compose::merged_config(&image_cfg, unit))
}

/// Resolver entries for a VM outside the service list (a run's primary, a CI job VM), using `names`
/// at `ip`. Preserve service names: the switch keeps the last entry, so appending a
/// duplicate would override the service.
pub fn unclaimed_hosts(
    names: &[&str],
    claimed: &[(String, String)],
    ip: Ipv4Addr,
) -> Vec<(String, String)> {
    let mut hosts: Vec<(String, String)> = Vec::new();
    for name in names {
        let name = name.to_ascii_lowercase();
        if claimed.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            eprintln!(
                "virtkit: warning: {name} resolves to the service that claims it, not to the VM at {ip}"
            );
        } else if !hosts.iter().any(|(n, _)| *n == name) {
            hosts.push((name, ip.to_string()));
        }
    }
    hosts
}

/// The `n`th static service address, counted from the TOP of the subnet down
/// (`n = 0` → broadcast - 1). DHCP leases (a dev VM, a CI job VM) grow from the
/// bottom (.2 up), so the two never collide in practice.
pub fn nth_static_ip(gateway: Ipv4Addr, prefix: u8, n: u32) -> Result<Ipv4Addr> {
    // Reject prefixes with no usable static/DHCP host range: /31 and /32 have no
    // (or one) host, and the `- 2` below would underflow at /32.
    if !(2..=30).contains(&prefix) {
        bail!("invalid subnet prefix /{prefix}");
    }
    let hosts = 2u64.pow(32 - u32::from(prefix)) - 2; // minus network + broadcast
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(gateway) & mask;
    // keep clear of the gateway and leave the low half to the DHCP pool.
    if u64::from(n) >= hosts / 2 {
        bail!("too many services for a /{prefix} subnet");
    }
    Ok(Ipv4Addr::from(network | (hosts as u32 - n)))
}

/// Re-export the shared guest MAC derivation to preserve existing driver call sites.
pub use vk_core::net::mac_for_ip;

pub use crate::vmm::MAX_NICS;

/// Hands out the static addresses of the NICs after eth0, continuing the same top-down
/// region the service addresses come from ([`nth_static_ip`]) so an extra NIC never lands
/// in the DHCP pool that grows from the bottom.
///
/// Started past the last service slot, so every service's eth0 keeps the address it had
/// before anything on the LAN grew a second NIC — service names resolve to that address,
/// and a published port is written against it. The addresses handed out here are ordered
/// but not otherwise stable: adding a service or changing a NIC count re-lays them out,
/// which is why only eth0 is name-resolvable.
pub struct ExtraNics {
    next: u32,
}

impl ExtraNics {
    /// Allocate above `slots` static addresses already spoken for (the LAN's service
    /// count — 0 when the run has no siblings).
    pub fn after_slots(slots: u32) -> Self {
        ExtraNics { next: slots }
    }

    /// The addresses for one guest's NICs after eth0 — `count` of them, in interface
    /// order (eth1 first). `count` 0 yields none and consumes nothing.
    pub fn take(&mut self, gateway: Ipv4Addr, prefix: u8, count: u32) -> Result<Vec<Ipv4Addr>> {
        (0..count)
            .map(|_| {
                let ip = nth_static_ip(gateway, prefix, self.next)?;
                self.next += 1;
                Ok(ip)
            })
            .collect()
    }
}

/// Guest vsock port for a sibling's reparented `vk-agent serve` after an image-init
/// handoff, or for its service-mode `VIRTKIT_SERVE=1` exec server. The job supervisor's
/// `prepare` dials it (bridged to the host in `boot_unit`) to gate on each service's
/// readiness. Mirrors the primary path's port.
pub const VSOCK_PORT: u32 = 4444;

/// A unit's base vsock socket, in its runtime dir: the VMM's, and the switch's for its NICs.
pub const VSOCK_SOCKET: &str = "vsock.sock";

/// A modular image kernel needs ttyS0 until hvc0 is available. As on the primary,
/// the init setting selects PID 1. With vk's init, service mode forks the unit's
/// command and starts the exec server used to check readiness.
fn image_boot_tokens(
    kernel: &crate::run::KernelSource,
    init: crate::fullvm::InitSource,
    root: crate::run::RootMode,
) -> String {
    let mut frag = String::new();
    if kernel.is_image() {
        frag.push_str(" VIRTKIT_KERNEL=image");
    }
    if !init.is_image() {
        frag.push_str(" VIRTKIT_MODE=service VIRTKIT_SERVE=1");
    }
    frag.push_str(&init.handoff_tokens());
    frag.push_str(root.cmdline_token());
    frag
}

/// An explicit service path overrides the run's kernel. Image kernels are selected later.
fn unit_kernel<'a>(source: &'a crate::run::KernelSource, pinned: &'a Path) -> &'a Path {
    match source {
        crate::run::KernelSource::Path(path) => path,
        crate::run::KernelSource::Default | crate::run::KernelSource::Image(_) => pinned,
    }
}

/// Build a sibling's command line from its boot arguments, network, shares and other settings in
/// `vk_args`, and `x-virtkit.kernel_args`, in that order. [`crate::fullvm::push_kernel_args`]
/// checks the full length. `preinit` supplies the handoff tokens for a preinit boot.
/// `None` selects the agent-service boot.
fn unit_cmdline(
    preinit: Option<&str>,
    hostname: &str,
    vk_args: &str,
    kernel_args: &[String],
) -> Result<String> {
    let mut cmdline = if let Some(handoff_frag) = preinit {
        // Preinit boot, mirroring the primary path (`run::build_and_boot`): the
        // agent starts as /init and pivots into the unit's root. With vk's init it
        // forks the unit's command. Otherwise it execs the configured init (default
        // /sbin/init) or the entrypoint and command from the boot config. Service
        // mode reads VIRTKIT_VSOCK_PORT after the pivot. The handoff server inherits
        // the socket selected at agent startup.
        format!(
            "console=ttyS0 pci=conf1 VIRTKIT_PIVOT=/dev/vda \
             VIRTKIT_VSOCK_PORT={VSOCK_PORT} VIRTKIT_HOSTNAME={}{handoff_frag}",
            hostname
        )
    } else {
        // Default agent-service boot: the agent stays PID 1 and forks the unit's
        // entrypoint (VIRTKIT_MODE=service). The network settings in `vk_args` give it a
        // static address and, unless eth0 is a host tap, the switch gateway as default
        // route and resolver (its DNS answers the service names and forwards the rest).
        // VIRTKIT_SERVE=1 brings up the vsock exec
        // server (on VSOCK_PORT) so prepare can poll readiness.
        format!(
            "console=ttyS0 rdinit=/init VIRTKIT_PIVOT=/dev/vda VIRTKIT_MODE=service \
             VIRTKIT_SERVE=1 VIRTKIT_VSOCK_PORT={VSOCK_PORT} VIRTKIT_HOSTNAME={}",
            hostname
        )
    };
    cmdline.push_str(vk_args);
    crate::fullvm::push_kernel_args(&mut cmdline, kernel_args)?;
    Ok(cmdline)
}

/// Boot one unit in `dir` (its runtime state: overlay, sockets, console, boot
/// initramfs — distinct from where the image lives): a throwaway CoW overlay over
/// its clean ext4, booted through the agent initramfs which also carries the unit's
/// merged runtime config — VIRTKIT_MODE=service then forks its argv. Static address,
/// attached to the owner's switch over vsock; compose volumes are virtiofs bind
/// mounts. Returns the VMM child plus any socket-forward children — all tied to the
/// calling process.
pub fn boot_unit(
    svc: &Provisioned,
    dir: &Path,
    kernel: &Path,
    agent: &Path,
    net_port: u32,
    gateway: Ipv4Addr,
) -> Result<(Child, Vec<Child>)> {
    // Same refusal as the primary path (`run::build_and_boot`), before this touches
    // anything: the axis has PID 1 exec this unit's entrypoint, so a unit naming none would
    // boot the image's init instead — the silent skip the axis exists to end. `config` is
    // the merged one, so a compose `entrypoint:`/`command:` counts.
    if svc.init == crate::run::InitSource::Entrypoint && svc.config.argv().is_empty() {
        bail!(
            "service {}: x-virtkit `init: entrypoint` needs an ENTRYPOINT or CMD — its image \
             declares neither, and no compose `entrypoint:`/`command:` supplies one",
            svc.name
        );
    }
    // Its disks are opened by path: not what was put since in the place of an image resolved.
    for guard in &svc.guards {
        guard
            .check_path()
            .with_context(|| format!("service {}: its image", svc.name))?;
    }
    let kernel = unit_kernel(&svc.kernel, kernel);
    if matches!(svc.kernel, crate::run::KernelSource::Path(_)) && !kernel.is_file() {
        bail!(
            "service {}: x-virtkit kernel file not found at {}",
            svc.name,
            kernel.display()
        );
    }
    // Every start, restarts included: the tap may have gone or been taken since the last.
    if let Some(tap) = &svc.tap {
        crate::net::probe_tap(&tap.tap).with_context(|| format!("service {}", svc.name))?;
    }
    let vsock = dir.join(VSOCK_SOCKET);
    let console = dir.join(crate::run::CONSOLE_LOG);

    // The image's content identity keys every persistence this unit opted into (its root, its
    // `overlay,persist` uppers): a new image resets them. `ext4` is content-addressed, so its
    // path is that identity — see `unit_image_id`, which derives the same for the primary.
    let root_image_id = svc.ext4.to_string_lossy().into_owned();
    // The root disk (vda). Default: a throwaway CoW over the clean image, fresh every start.
    // `persist_root`: a standalone persistent qcow2, kept across starts and reset only when the
    // image changes — the same disk the primary path boots for a `persist_root` primary.
    let root_lock = svc
        .persist_root_backing
        .as_deref()
        .map(lock_persist_root)
        .transpose()
        .with_context(|| format!("service {}", svc.name))?;
    let overlay = match &svc.persist_root_backing {
        Some(backing) => crate::compose::ensure_persist_root(backing, &svc.ext4, &root_image_id)
            .with_context(|| format!("service {}: persistent root", svc.name))?,
        None => {
            let overlay = dir.join(format!("{}-overlay.qcow2", svc.name));
            let _ = std::fs::remove_file(&overlay);
            create_overlay(&svc.ext4, &overlay)?;
            overlay
        }
    };
    remove_stale_exec_socket(&vsock);

    // The init/kernel axes are a uniform per-unit property (from the unit's compose
    // `x-virtkit` marker), applied identically here for a sibling and in the primary
    // path (`run::build_and_boot`). Preinit runs the agent as /init to hand off to
    // the image's init or load a modular image kernel's boot drivers before the root
    // pivot. An explicit kernel file follows the same boot path as vk's kernel.
    let image_boot = svc.init.is_image() || svc.kernel.is_image();
    // Both initramfs images carry the agent and the unit's config. An image kernel
    // and its boot modules come from the clean ext4 that backs a fresh overlay, or from
    // the kernel image `from` names.
    let cpio = dir.join("initramfs.cpio");
    let (boot_kernel, handoff_frag) = if image_boot {
        let kernel_ext4 = match (svc.kernel.from_image(), &svc.kernel_image) {
            (None, _) => &svc.ext4,
            (Some(_), Some(image)) => image,
            (Some(from), None) => {
                bail!(
                    "service {}: kernel image {from} was never resolved",
                    svc.name
                )
            }
        };
        let boot = crate::fullvm::prepare(
            kernel_ext4,
            agent,
            &dir.join("vmlinuz"),
            &cpio,
            Some(&svc.config),
            &svc.kernel,
            kernel,
            &[],
        )?;
        crate::fullvm::check_virtiofs(
            boot.no_virtiofs.as_deref(),
            svc.volumes.iter().any(crate::compose::Volume::is_virtiofs),
            "the service's volumes",
            "or drop its x-virtkit.kernel",
        )
        .with_context(|| format!("service {}", svc.name))?;
        (
            boot.kernel,
            image_boot_tokens(&svc.kernel, svc.init, svc.root),
        )
    } else {
        // The boot medium: agent + the unit's merged config, rebuilt on every start so
        // it always reflects the owner's current view.
        crate::initramfs::build_agent_initramfs_with_config(agent, Some(&svc.config), &cpio)?;
        (kernel.to_path_buf(), String::new())
    };

    // compose volumes: each bind mount is its own virtiofs share, except `disk` ones (see
    // below), which never touch virtiofs at all.
    let mut aux: Vec<Child> = Vec::new();
    let mut shares: Vec<crate::vmm::FsShare> = Vec::new();
    // Lock before spawning helpers so a busy volume leaves none to stop.
    let disk_locks = lock_disk_volumes(&svc.volumes)?;
    // The DAX window each of this service's shares gets (its own `x-virtkit.dax`, else the
    // run-wide default already folded in before provisioning).
    let dax = crate::run::dax_share(svc.dax, None);
    // The first directory bind maps the service's run user to the host user if the VMM
    // cannot switch ids (see `crate::runuser`). Look up names on the service's live root
    // disk, including `persist_root`.
    let root_disk = overlay.clone();
    let id_maps = std::cell::OnceCell::new();
    let bind_maps = || {
        id_maps
            .get_or_init(|| crate::runuser::bind_id_maps(&svc.config.user, Some(&root_disk)))
            .clone()
    };
    let mut virtiofs = String::new();
    // Tags the agent should mount behind a tmpfs-backed overlay (`host:guest:overlay`),
    // exactly as the primary's own `-v`/compose volumes do in `run::build_and_boot` — a
    // sibling unit's `:overlay` volume was parsed into `vol.overlay` but never reached the
    // guest, so it silently mounted as a plain (non-overlaid) virtiofs share instead.
    let mut overlay_tags: Vec<String> = Vec::new();
    // A single-file bind can't be mounted onto the guest file path (virtio-fs shares a
    // directory), exactly as the primary path handles it: served by the single-file fs,
    // mounted at a hidden dir, and symlinked into place — collected here and turned into
    // VIRTKIT_SYMLINKS below. Without this, a sibling's single-file volume mounted the
    // share directly at the guest path, turning what should be a file into a directory.
    let mut file_bind_links: Vec<(String, String)> = Vec::new();
    // Disk-backed devices attached after the unit's own overlay disk (vda) — so vdb, vdc, … in
    // the order pushed here: each `disk` volume, and each `overlay,persist` upper (whose write
    // layer is a persistent ext4 rather than tmpfs). `disks` starts with vda so
    // `vd_name(disks.len())` names the next device correctly whatever the interleaving, exactly
    // as `run::build_and_boot` names the primary's own such devices.
    let mut disks: Vec<crate::vmm::Disk> = vec![crate::vmm::Disk::overlay(overlay)];
    let mut disk_devices = String::new();
    // `tag:/dev/vdN` for each `overlay,persist` volume: the agent mounts that ext4 as the
    // overlay's upper layer instead of a fresh tmpfs. The base image's identity, which keys the
    // upper's coherence (a stale upper is reset when it changes).
    let mut overlay_disk_pairs: Vec<String> = Vec::new();
    // Give each socket volume a bridged vsock port and a tied host-side forwarder.
    let mut socket_specs: Vec<String> = Vec::new();
    let mut socket_ports: Vec<u32> = Vec::new();
    let mut socket_guests: Vec<PathBuf> = Vec::new();
    for (i, vol) in svc.volumes.iter().enumerate() {
        crate::compose::require_share_source(vol)?;
        if vol.socket {
            // Reject a second forwarder whose bind would orphan the first socket inode.
            let guest = crate::compose::normalized_guest(&vol.guest);
            if socket_guests.contains(&guest) {
                bail!("socket volume {}: declared twice", vol.guest);
            }
            let port = crate::run::socket_volume_port(socket_ports.len(), &vol.guest)?;
            aux.push(crate::spawn::spawn_socket_forward(
                &vsock,
                port,
                &vol.host,
                &dir.join(format!("socket-fwd-{port}.log")),
            )?);
            socket_specs.push(format!("{}:{port}", vol.guest));
            socket_ports.push(port);
            socket_guests.push(guest);
            continue;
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
                // The upper is a host-backed ext4 disk (reset when the base image or lower tree
                // changes), attached after vda like a disk volume; the agent uses it in place of
                // the default tmpfs so overlay writes survive across boots.
                let backing = crate::compose::ensure_persist_overlay_backing(vol, &root_image_id)?;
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

    // How this sibling joins the switch: eth0 then its NICs after it, on `net_port` + the
    // interface index (the ports the switch bound for it), all sharing eth0's prefix — one
    // segment, one subnet. Each NIC's MAC derives from its address, so the switch's per-MAC
    // DHCP reservation hands back this exact IP (== the address the resolver advertises for
    // the sibling's name) to an image whose own systemd DHCPs eth0.
    let mut addrs = vec![svc.addr];
    addrs.extend_from_slice(&svc.extra_ips);
    let attach = crate::vmm::switch_attach(&vsock, net_port, &addrs, svc.prefix, gateway);
    // A tap guest takes eth0 on the tap: the switch ports shift to eth1 upward, unrouted.
    let net_cmdline = match &svc.tap {
        Some(tap) => tap.cmdline(&addrs, svc.prefix, &svc.tap_hosts),
        None => attach.cmdline.clone(),
    };
    let net = match &svc.tap {
        Some(tap) => crate::vmm::Net::Tap {
            tap: tap.tap.clone(),
            mac: tap.mac.clone(),
        },
        None => crate::vmm::Net::None,
    };

    // Build and spawn the VMM. On any failure, kill the socket-forward children already
    // spawned above before returning — Child's Drop does not kill, so a soft error
    // return would otherwise orphan them for the owner's lifetime.
    let spawn_vmm = move || -> Result<Child> {
        // Both boot paths use the same network settings and virtiofs shares.
        let mut vk_args = String::new();
        // Without a tap, the switch attach: static address, the gateway as default route and
        // resolver (its DNS answers the service names and forwards the rest), and the NICs
        // after eth0.
        vk_args.push_str(&net_cmdline);
        if !virtiofs.is_empty() {
            vk_args.push_str(&format!(" VIRTKIT_VIRTIOFS={virtiofs}"));
        }
        // Charged before the tag list is built: a share whose window will not fit must not
        // be named to the agent, which would mount it `dax=always` and be refused every boot.
        let mem = svc.mem.clone().unwrap_or_else(|| DEFAULT_MEM.into());
        crate::vmm::apply_dax_budget(&mut shares, &mem);
        let dax_tags = crate::run::dax_tags(&shares);
        if !dax_tags.is_empty() {
            vk_args.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX={dax_tags}"));
        }
        // Tell the agent which shares use `dax=inode` and a file-size floor.
        let dax_inode_tags = crate::run::dax_inode_tags(&shares);
        if !dax_inode_tags.is_empty() {
            vk_args.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX_INODE={dax_inode_tags}"));
        }
        // Idle page-cache trimming: a service that idles between requests gives the file
        // cache it piled up back to the host, not just the pages its processes freed. A
        // Linux service has its own balloon in every init mode.
        crate::run::push_knob(
            &mut vk_args,
            &crate::run::reclaim_cmdline(crate::run::effective_reclaim(svc.reclaim, None), &mem)?,
        );
        if !overlay_tags.is_empty() {
            vk_args.push_str(&format!(
                " VIRTKIT_VIRTIOFS_OVERLAY={}",
                overlay_tags.join(",")
            ));
        }
        if !overlay_disk_pairs.is_empty() {
            vk_args.push_str(&format!(
                " VIRTKIT_VIRTIOFS_OVERLAY_DISK={}",
                overlay_disk_pairs.join(",")
            ));
        }
        if !file_bind_links.is_empty() {
            let symlink_specs: Vec<String> = file_bind_links
                .iter()
                .map(|(src, dest)| format!("{src}:{dest}"))
                .collect();
            vk_args.push_str(&format!(" VIRTKIT_SYMLINKS={}", symlink_specs.join(",")));
        }
        if !disk_devices.is_empty() {
            vk_args.push_str(&format!(" VIRTKIT_DISKS={disk_devices}"));
        }
        if !socket_specs.is_empty() {
            vk_args.push_str(&format!(" VIRTKIT_SOCKETS={}", socket_specs.join(",")));
        }
        let cmdline = unit_cmdline(
            image_boot.then_some(handoff_frag.as_str()),
            &svc.hostname,
            &vk_args,
            &svc.kernel_args,
        )
        .with_context(|| format!("service {}", svc.name))?;

        // Attach network and socket-volume bridges plus the exec channel polled for service
        // readiness. libkrun needs explicit per-port listeners.
        let mut vsock_ports = vec![crate::vmm::VsockPort::exec(&vsock, VSOCK_PORT)];
        let nics = attach.nics;
        for port in &socket_ports {
            vsock_ports.push(crate::vmm::VsockPort::bridge(&vsock, *port));
        }
        let usb =
            crate::run::usb_devices(&svc.usb).with_context(|| format!("service {}", svc.name))?;
        if svc.kernel == crate::run::KernelSource::Default {
            crate::run::check_usb_kernel(&usb, &boot_kernel)
                .with_context(|| format!("service {}", svc.name))?;
        }
        let identity = system_identity(svc.smbios.as_ref())
            .with_context(|| format!("service {}", svc.name))?;
        let spec = crate::vmm::VmSpec {
            kernel: boot_kernel,
            cmdline,
            disks,
            initramfs: Some(cpio),
            shares,
            vsock_ports,
            cpus: svc.cpus.unwrap_or(DEFAULT_CPUS),
            mem,
            net,
            nics,
            // Like the job VM: freed guest pages go back to the host, so a service
            // that idles between jobs stops holding its peak RAM against the ones
            // sharing the box.
            balloon: true,
            balloon_sizing: false,
            serial_log: console.clone(),
            // an image (stock) kernel keeps serial via the VIRTKIT_KERNEL=image token.
            console_serial: false,
            pmu: false,
            // This service's own `x-virtkit.nested` — a sibling that is itself a
            // hypervisor gets VMX/SVM; every other one keeps it masked.
            nested: svc.nested,
            pass_fds: disk_locks
                .iter()
                .chain(&root_lock)
                .map(std::os::fd::AsRawFd::as_raw_fd)
                .collect(),
            chunk_dirs: Default::default(),
            chunk_fds: Vec::new(),
            proc_name: crate::vmm::resolve_proc_name(&svc.name),
            // A compose service reboots in place on a guest reset (see keep()).
            reboot: true,
            numa: crate::numa::Numa::Auto,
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
            control: crate::vmm::vm_control_socket(dir),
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
        // The one VMM spawn shared with `vk run`/`vk build`/the job VM: tied (PDEATHSIG)
        // so a service VMM dies with its owner, and clears CLOEXEC on the embedded-kernel
        // and pass-fds so they survive the exec into the VMM subprocess.
        crate::run::spawn_vmm(&*vmm, &spec, crate::prio::Prio::Normal)
            .with_context(|| format!("spawning {}", vmm.name()))
    };
    match spawn_vmm() {
        Ok(child) => Ok((child, aux)),
        Err(e) => {
            for c in &mut aux {
                let _ = c.kill();
            }
            Err(e)
        }
    }
}

/// Unlink `vsock` (the base path, a stale file from an older `vk`) and its exec-port suffix
/// (`vsock.sock_<VSOCK_PORT>`) before a boot rebinds them — a repeat `vk service up`
/// after a `down` reuses the same `dir`, and a stale file left over from the
/// previous boot makes libkrun's vsock port bind fail (EEXIST) even though
/// nothing is listening on it any more.
///
/// Deliberately narrower than `run::remove_stale_sockets`: it must NOT touch the
/// bridge port (`vsock.sock_<net_port>`), because that one belongs to the switch —
/// a long-lived peer of the whole compose run, not of this one unit — which dials
/// it once and never redials. Removing it here would boot a unit whose own network
/// interface configures fine while every peer sees "no route to host", because the
/// switch is never coming back to redial a path this unit's own restart erased.
fn remove_stale_exec_socket(vsock: &Path) {
    // Best-effort: absent is the common case (first boot), and any file this fails
    // to remove surfaces immediately as EEXIST from libkrun's vsock bind.
    let _ = std::fs::remove_file(vsock);
    let _ = std::fs::remove_file(vk_core::net::hybrid_socket(vsock, VSOCK_PORT));
}

/// Create a CoW qcow2 `overlay` over the ro raw `ext4` base. The backing reference is
/// stored verbatim, so canonicalize the base to an absolute path — a relative one would
/// be resolved against the overlay's directory and break.
fn create_overlay(ext4: &Path, overlay: &Path) -> Result<()> {
    let base =
        std::fs::canonicalize(ext4).with_context(|| format!("locating {}", ext4.display()))?;
    crate::qcow2::create_overlay(overlay, &base)
}

/// Create missing `disk` backing files and lock each volume and `overlay,persist` upper for one
/// guest. Concurrent writes from two guests can corrupt the ext4 filesystem. Keep the files
/// open through spawn and pass their fds in `VmSpec::pass_fds` so the VMM holds the locks
/// across in-place reboots until it exits.
pub(crate) fn lock_disk_volumes<'a>(
    vols: impl IntoIterator<Item = &'a crate::compose::Volume>,
) -> Result<Vec<std::fs::File>> {
    use std::os::unix::fs::MetadataExt;
    let mut locks: Vec<std::fs::File> = Vec::new();
    // Detect duplicates by (dev, ino) before the guest hits its own lock.
    let mut ids: Vec<(u64, u64)> = Vec::new();
    for vol in vols {
        if let Some(backing) = vol.persist_backing.as_deref().filter(|_| vol.persist) {
            let what = format!("persistent overlay {} ({})", vol.guest, backing.display());
            locks.push(crate::run::lock_beside(backing, |f| in_use(&what, f))?);
        }
        if !vol.disk {
            continue;
        }
        crate::compose::ensure_disk_backing(vol)?;
        // Identify vk-managed disks by the volume names users supplied.
        let what = match &vol.named {
            Some(named) => format!("volume {:?} ({})", named.name, vol.host.display()),
            None => format!("disk volume {}", vol.host.display()),
        };
        let md = std::fs::metadata(&vol.host).with_context(|| what.clone())?;
        if ids.contains(&(md.dev(), md.ino())) {
            bail!("{what}: declared twice");
        }
        locks.push(crate::run::lock_exclusive(&vol.host, |f| in_use(&what, f))?);
        ids.push((md.dev(), md.ino()));
    }
    Ok(locks)
}

/// The SMBIOS system UUID and serial number for a compose guest booted directly from
/// a kernel. Without either value, the guest gets no SMBIOS tables.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SystemIdentity {
    pub uuid: Option<[u8; 16]>,
    pub serial: Option<String>,
}

/// Resolve the guest's system UUID and serial number at startup. Both are `None` if
/// `smbios` is `None`. When `uuid_file` is set, the caller holds the lock on the
/// adjacent persistent root so concurrent starts cannot generate different UUIDs.
pub fn system_identity(smbios: Option<&crate::compose::Smbios>) -> Result<SystemIdentity> {
    let Some(smbios) = smbios else {
        return Ok(SystemIdentity::default());
    };
    let uuid = match (&smbios.uuid, &smbios.uuid_file) {
        (Some(uuid), _) => *uuid,
        (None, Some(file)) => crate::uefi::kept_uuid(file)?,
        (None, None) => crate::uefi::random_uuid_v4()?,
    };
    let serial = (smbios.serial.clone()).unwrap_or_else(|| crate::compose::uuid_text(&uuid));
    Ok(SystemIdentity {
        uuid: Some(uuid),
        serial: Some(serial),
    })
}

/// Lock the `persist_root` disk `backing` for one guest, as [`lock_disk_volumes`] does a volume,
/// before [`crate::compose::ensure_persist_root`] may replace it.
pub(crate) fn lock_persist_root(backing: &Path) -> Result<std::fs::File> {
    let what = format!("persistent root {}", backing.display());
    crate::run::lock_beside(backing, |f| in_use(&what, f))
}

/// Report which disk is busy and, if known, who holds the lock on `file`.
fn in_use(what: &str, file: &std::fs::File) -> anyhow::Error {
    let holder = crate::run::flock_holder(file)
        .map(|h| format!(" ({h})"))
        .unwrap_or_default();
    anyhow::anyhow!(
        "{what} is in use by another guest{holder}: one guest mounts it at a time, \
         until that guest's VM exits (it may still be shutting down)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_keeps_its_generated_uuid_only_beside_a_persistent_root() {
        use crate::compose::{Smbios, uuid_text};
        assert_eq!(system_identity(None).unwrap(), SystemIdentity::default());

        let dir = crate::testtmp::Scratch::dir(format!("vk-smbios-{}", std::process::id()));
        let kept = Smbios {
            uuid_file: Some(dir.join("app.qcow2.uuid")),
            ..Default::default()
        };
        let first = system_identity(Some(&kept)).unwrap();
        assert_eq!(first.serial, first.uuid.as_ref().map(uuid_text));
        assert_eq!(system_identity(Some(&kept)).unwrap(), first);
        let fresh = system_identity(Some(&Smbios::default())).unwrap();
        assert_ne!(fresh.uuid, first.uuid);

        // Explicit values take precedence. Setting the serial number preserves the saved UUID.
        let named = Smbios {
            serial: Some("SN-42".into()),
            ..kept.clone()
        };
        let named = system_identity(Some(&named)).unwrap();
        assert_eq!(named.uuid, first.uuid);
        assert_eq!(named.serial.as_deref(), Some("SN-42"));
        let given = Smbios {
            uuid: Some([7; 16]),
            ..kept.clone()
        };
        assert_eq!(system_identity(Some(&given)).unwrap().uuid, Some([7; 16]));
        assert_eq!(system_identity(Some(&kept)).unwrap(), first);

        // Reject a damaged file because replacing the UUID would change the guest's identity.
        std::fs::write(dir.join("app.qcow2.uuid"), b"short").unwrap();
        let err = format!("{:#}", system_identity(Some(&kept)).unwrap_err());
        assert!(err.contains("app.qcow2.uuid holds 5 bytes"), "{err}");
        assert!(err.contains("delete it"), "{err}");
    }

    /// Distinguish a duplicate declaration from another guest's lock. Run alone because
    /// a sibling test's fork could hold the lock until exec.
    #[test]
    fn a_disk_volume_is_locked_for_one_guest_at_a_time() {
        if crate::testutil::rerun_alone(
            "units::tests::a_disk_volume_is_locked_for_one_guest_at_a_time",
        ) {
            return;
        }
        let dir = vk_testtmp::Scratch::dir("disk-lock");
        let host = dir.join("data.qcow2");
        std::fs::write(&host, "").unwrap();
        let spec = format!("{}:/data:disk", host.display());
        let vol = crate::compose::parse_volume(&spec, Path::new("/b"))
            .unwrap()
            .unwrap();
        let held = lock_disk_volumes([&vol]).unwrap();
        let err = lock_disk_volumes([&vol]).unwrap_err();
        assert!(
            format!("{err:#}").contains("in use by another guest"),
            "{err:#}"
        );
        drop(held);
        lock_disk_volumes([&vol]).unwrap();
        let err = lock_disk_volumes([&vol, &vol]).unwrap_err();
        assert!(format!("{err:#}").contains("declared twice"), "{err:#}");
        // A named volume is reported by its name.
        let named = crate::compose::Volume {
            named: Some(crate::compose::NamedVolume {
                name: "data".into(),
                shared: false,
                external: false,
            }),
            ..vol
        };
        let _held = lock_disk_volumes([&named]).unwrap();
        let err = lock_disk_volumes([&named]).unwrap_err();
        assert!(format!("{err:#}").contains("volume \"data\" ("), "{err:#}");
    }

    /// Persistent roots and uppers are replaced when their image changes, so their lock holds
    /// whichever file is there.
    #[test]
    fn a_persistent_backing_is_locked_for_one_guest_at_a_time() {
        if crate::testutil::rerun_alone(
            "units::tests::a_persistent_backing_is_locked_for_one_guest_at_a_time",
        ) {
            return;
        }
        let dir = vk_testtmp::Scratch::dir("persist-lock");
        let root = dir.join("roots/db.qcow2");
        let held = lock_persist_root(&root).unwrap();
        std::fs::write(&root, "replaced").unwrap();
        let err = format!("{:#}", lock_persist_root(&root).unwrap_err());
        assert!(
            err.contains("persistent root") && err.contains("in use by another guest"),
            "{err}"
        );
        drop(held);
        lock_persist_root(&root).unwrap();

        std::fs::create_dir(dir.join("src")).unwrap();
        let spec = format!("{}:/w:overlay,persist", dir.join("src").display());
        let vol = crate::compose::Volume {
            persist_backing: Some(dir.join("overlays/db/w.qcow2")),
            ..crate::compose::parse_volume(&spec, Path::new("/b"))
                .unwrap()
                .unwrap()
        };
        let held = lock_disk_volumes([&vol]).unwrap();
        assert_eq!(held.len(), 1);
        let err = format!("{:#}", lock_disk_volumes([&vol]).unwrap_err());
        assert!(
            err.contains("persistent overlay /w (") && err.contains("in use"),
            "{err}"
        );
        drop(held);
        lock_disk_volumes([&vol]).unwrap();
    }

    #[test]
    fn a_services_kernel_args_end_its_command_line_on_either_boot() {
        let args = ["vsyscall=xonly".to_string(), "quiet".to_string()];
        let vk = " VIRTKIT_NET=x VIRTKIT_SOCKETS=y";
        // Preinit boot, then the agent-service boot.
        for (preinit, head) in [
            (Some(" VIRTKIT_KERNEL=image"), "console=ttyS0 pci=conf1 "),
            (None, "console=ttyS0 rdinit=/init "),
        ] {
            let cmdline = unit_cmdline(preinit, "db", vk, &args).unwrap();
            assert!(cmdline.starts_with(head), "{cmdline}");
            let frag = preinit.unwrap_or_default();
            let tail = format!("VIRTKIT_HOSTNAME=db{frag}{vk} vsyscall=xonly quiet");
            assert!(cmdline.ends_with(&tail), "{cmdline}");
            let plain = unit_cmdline(preinit, "db", vk, &[]).unwrap();
            assert_eq!(
                plain,
                cmdline.strip_suffix(" vsyscall=xonly quiet").unwrap()
            );
            let long = ["a".repeat(crate::fullvm::MAX_KERNEL_CMDLINE)];
            assert!(unit_cmdline(preinit, "db", vk, &long).is_err());
        }
    }

    #[test]
    fn image_boot_tokens_run_the_entrypoint_only_when_the_agent_keeps_pid_1() {
        use crate::fullvm::InitSource;
        use crate::run::{KernelSource, RootMode};
        let tokens = image_boot_tokens(&KernelSource::IMAGE, InitSource::Default, RootMode::Rw);
        assert!(
            tokens.contains("VIRTKIT_MODE=service VIRTKIT_SERVE=1"),
            "{tokens}"
        );
        assert!(tokens.contains("VIRTKIT_KERNEL=image"), "{tokens}");
        // The image's own init or entrypoint takes PID 1 instead.
        for init in [InitSource::Image, InitSource::Entrypoint] {
            for kernel in [KernelSource::IMAGE, KernelSource::Default] {
                let tokens = image_boot_tokens(&kernel, init, RootMode::Rw);
                assert!(!tokens.contains("VIRTKIT_MODE"), "{tokens}");
                assert!(!tokens.contains("VIRTKIT_SERVE"), "{tokens}");
                assert!(tokens.contains("VIRTKIT_INIT="), "{tokens}");
            }
        }
        // An explicit kernel path leaves the unit's console on hvc0.
        let tokens = image_boot_tokens(
            &KernelSource::Path("/k/vmlinux".into()),
            InitSource::Image,
            RootMode::Ro,
        );
        assert!(!tokens.contains("VIRTKIT_KERNEL"), "{tokens}");
        assert!(tokens.ends_with(" ro"), "{tokens}");
    }

    #[test]
    fn a_unit_boots_its_own_kernel_file() {
        use crate::run::KernelSource;
        let pinned = Path::new("/vk/vmlinux");
        let own = KernelSource::Path("/k/vmlinux".into());
        assert_eq!(unit_kernel(&own, pinned), Path::new("/k/vmlinux"));
        for source in [KernelSource::Default, KernelSource::IMAGE] {
            assert_eq!(unit_kernel(&source, pinned), pinned);
        }
    }

    #[test]
    fn only_a_kernel_from_another_image_is_resolved() {
        use crate::run::KernelSource;
        let disk = |rootfs: &str| crate::image::ResolvedImage::Disk {
            rootfs: rootfs.into(),
            config: None,
            guard: None,
        };
        // Only a kernel `from` another image asks the resolver for anything.
        for kernel in [
            KernelSource::Default,
            KernelSource::IMAGE,
            KernelSource::image_file("/boot/vmlinuz").unwrap(),
            KernelSource::Path("/k".into()),
        ] {
            let got = kernel_image(&kernel, |_| panic!("resolved {kernel:?}")).unwrap();
            assert!(got.is_none());
        }
        let from = KernelSource::image(Some("local/k"), Some("/boot/vmlinuz")).unwrap();
        let got = kernel_image(&from, |image| {
            assert_eq!(image, "local/k");
            Ok(disk("/cache/k/runner.ext4"))
        })
        .unwrap();
        assert_eq!(got.unwrap().0, Path::new("/cache/k/runner.ext4"));
        let err = kernel_image(&from, |_| anyhow::bail!("refused")).unwrap_err();
        assert_eq!(format!("{err:#}"), "kernel image local/k: refused");
    }

    #[test]
    fn unclaimed_hosts_leaves_a_services_name_to_it() {
        let ip = Ipv4Addr::new(192, 168, 127, 2);
        let claimed = vec![
            ("web".to_string(), "192.168.127.254".to_string()),
            ("Build".to_string(), "192.168.127.253".to_string()),
        ];
        // Skip claimed names in any case, deduplicate, and lowercase names to match switch
        // lookups.
        assert_eq!(
            unclaimed_hosts(&["Dev", "web", "dev", "build"], &claimed, ip),
            vec![("dev".to_string(), "192.168.127.2".to_string())]
        );
    }

    /// A private directory for one test, removed and recreated so a rerun starts clean; the
    /// `vk-units-` prefix and the pid keep concurrent test processes off each other's paths.
    /// Keep `tag` unique within this module.
    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-units-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A service started again does not boot what took the place of its image meanwhile.
    #[test]
    fn a_unit_refuses_an_image_put_in_the_place_of_its_own() {
        let dir = tmpdir("replaced");
        let unit = crate::compose::parse(
            "services:\n  app:\n    image: local/app\n",
            Path::new("."),
            &|_| None,
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        let cfg = Config {
            state_dir: Some(dir.clone()),
            local: crate::config::Local {
                dir: Some(dir.join("registry/img")),
            },
            ..Config::default()
        };
        let base = dir.join("registry/img/app");
        let make = || {
            std::fs::create_dir_all(&base).unwrap();
            std::fs::write(base.join("runner.ext4"), "disk").unwrap();
            std::fs::write(base.join("boot.kind"), "generic-disk").unwrap();
        };
        make();
        let siting = Siting {
            gateway: Ipv4Addr::LOCALHOST,
            prefix: 24,
            slot: 1,
            extra_ips: Vec::new(),
        };
        let svc = provision(&cfg, &dir, &[], &unit, siting).unwrap();
        std::fs::rename(dir.join("registry"), dir.join("away")).unwrap();
        make();
        let none = Path::new("/nonexistent");
        let err = boot_unit(&svc, &dir, none, none, 0, Ipv4Addr::LOCALHOST).unwrap_err();
        assert!(format!("{err:#}").contains("was replaced"), "{err:#}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn on_demand_build_rejects_an_image_service() {
        // `image:` services need the async pull and are materialized up front; the sync
        // on-demand start path must refuse one rather than silently do nothing.
        let unit = crate::compose::parse(
            "services:\n  redis:\n    image: redis:7\n",
            Path::new("."),
            &|_| None,
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        let opts = BuildOpts {
            build_args: vec![],
            kernel: "/nonexistent".into(),
            agent: "/nonexistent".into(),
            cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                registry: Some("none".into()),
                insecure: false,
                auth: Default::default(),
            }),
            local_scope: None,
            net: crate::build::BuildNet::All,
            audit: false,
            record: None,
            base_registry: None,
        };
        let err = ensure_unit_build_sync(
            &unit,
            Path::new("/nonexistent/state"),
            std::time::Duration::from_secs(1800),
            &opts,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("materialized up front"),
            "expected an image-service rejection, got: {err:#}"
        );
    }

    #[test]
    fn build_unit_ext4_re_addresses_an_edited_context() {
        // The premise the start path's adoption rests on: this address is a pure function of
        // the context, so two calls around an edit name different tier entries. It says
        // nothing about the adoption itself — that needs a real build, and lives in
        // `tests/service-ondemand-build-e2e.sh`.
        let tmp = tmpdir("drift");
        // `FROM scratch` so nothing is resolved over the network.
        std::fs::write(
            tmp.join("Dockerfile"),
            "FROM scratch\nCOPY payload /payload\n",
        )
        .unwrap();
        std::fs::write(tmp.join("payload"), "one").unwrap();
        let unit = crate::compose::parse(
            "services:\n  s:\n    build:\n      context: .\n",
            &tmp,
            &|_| None,
            None,
        )
        .unwrap()
        .pop()
        .unwrap();

        let before = build_unit_ext4(Path::new("/state"), &[], &unit, None).unwrap();
        std::fs::write(tmp.join("payload"), "two").unwrap();
        let after = build_unit_ext4(Path::new("/state"), &[], &unit, None).unwrap();
        assert_ne!(
            before, after,
            "editing the context must move the unit to another tier entry"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn static_ips_grow_from_the_subnet_top() {
        let gw: Ipv4Addr = "192.168.127.1".parse().unwrap();
        // /24: broadcast .255, so services get .254, .253, … — clear of the DHCP
        // pool growing from .2.
        assert_eq!(
            nth_static_ip(gw, 24, 0).unwrap(),
            "192.168.127.254".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            nth_static_ip(gw, 24, 3).unwrap(),
            "192.168.127.251".parse::<Ipv4Addr>().unwrap()
        );
        // half the subnet stays reserved for DHCP.
        assert!(nth_static_ip(gw, 24, 127).is_err());
        assert!(nth_static_ip(gw, 30, 1).is_err()); // /30 has one host, at most
        // out-of-range / degenerate prefixes are rejected, not left to overflow the
        // shift (/33, /0) or underflow the host count (/32, /31).
        assert!(nth_static_ip(gw, 0, 0).is_err());
        assert!(nth_static_ip(gw, 33, 0).is_err());
        assert!(nth_static_ip(gw, 32, 0).is_err());
        assert!(nth_static_ip(gw, 31, 0).is_err());
    }

    #[test]
    fn remove_stale_exec_socket_spares_the_bridge_port() {
        let dir = tmpdir("stale-exec-socket");
        let vsock = dir.join("vsock.sock");
        use std::os::unix::net::UnixListener;
        let _base = UnixListener::bind(&vsock).unwrap();
        let _exec = UnixListener::bind(vk_core::net::hybrid_socket(&vsock, VSOCK_PORT)).unwrap();
        let bridge = vk_core::net::hybrid_socket(&vsock, 1024);
        let _bridge = UnixListener::bind(&bridge).unwrap();

        remove_stale_exec_socket(&vsock);

        assert!(!vsock.exists());
        assert!(!vk_core::net::hybrid_socket(&vsock, VSOCK_PORT).exists());
        assert!(
            bridge.exists(),
            "the switch's own bridge socket must survive"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Extra NIC addresses continue the static region past the slots they are told about,
    /// so a service's eth0 keeps the address its slot alone decides.
    #[test]
    fn extra_nics_allocate_past_the_service_slots() {
        let gw: Ipv4Addr = "192.168.127.1".parse().unwrap();
        // Two services own the first two static addresses (.254, .253).
        assert_eq!(
            nth_static_ip(gw, 24, 0).unwrap().to_string(),
            "192.168.127.254"
        );
        assert_eq!(
            nth_static_ip(gw, 24, 1).unwrap().to_string(),
            "192.168.127.253"
        );
        let mut extra = ExtraNics::after_slots(2);
        assert_eq!(
            extra.take(gw, 24, 2).unwrap(),
            vec![
                "192.168.127.252".parse::<Ipv4Addr>().unwrap(),
                "192.168.127.251".parse().unwrap()
            ]
        );
        // The next guest continues where the last left off — no address is handed out twice.
        assert_eq!(
            extra.take(gw, 24, 1).unwrap(),
            vec!["192.168.127.250".parse::<Ipv4Addr>().unwrap()]
        );
        // A one-NIC guest asks for none and consumes nothing.
        assert!(extra.take(gw, 24, 0).unwrap().is_empty());
        assert_eq!(
            extra.take(gw, 24, 1).unwrap(),
            vec!["192.168.127.249".parse::<Ipv4Addr>().unwrap()]
        );
    }

    /// The static region is finite, so exhausting it is an error naming the subnet rather
    /// than an address that collides with the DHCP pool.
    #[test]
    fn extra_nics_run_out_with_the_static_region() {
        let gw: Ipv4Addr = "192.168.127.1".parse().unwrap();
        let mut extra = ExtraNics::after_slots(0);
        // /24: 254 hosts, the top half static — so 127 addresses, then it fails.
        assert!(extra.take(gw, 24, 127).is_ok());
        assert!(extra.take(gw, 24, 1).is_err());
    }
}
