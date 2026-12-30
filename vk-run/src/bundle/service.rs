//! Compose services whose `image:` points to a bundle boot on the run's LAN with their own
//! firmware and kernel. `vk build` creates these bundles from `FROM winiso:` or `FROM iso:`
//! Dockerfiles. The following rules describe Windows, with Linux exceptions below.
//!
//! Every start boots fresh overlays over the bundle's disks, with a new VM generation ID: a
//! restart is a new machine, as a Linux service's throwaway root is. The NIC's MAC derives from
//! the unit's address, so the switch's DHCP reservation hands Windows that address, with the
//! gateway as its resolver (which answers the other services' names). A service on a tap
//! (`x-virtkit.tap`) has it as its first NIC instead, the switch port leased without a route;
//! its static address, if any, and the run's names in its hosts file are set over qemu-ga
//! before its provisioning ([`crate::wintap`]).
//!
//! The service is up once its provisioning has run: the compose `command:`, else the image's
//! `CMD` (kept in the bundle's `layer.json`), run through qemu-ga as SYSTEM with `VK_HOSTNAME`,
//! `VK_IP`, `VK_PREFIX` and `VK_GATEWAY` ahead of the service's environment. It runs at every
//! start, so it must be safe to run again; its exit code 3010 or 1641 restarts Windows and runs
//! it once more, up to [`windows::MAX_RESTARTS`] times.
//!
//! A service started from its snapshot (`vk run --compose --from-snapshot`) resumes instead of
//! booting, provisioned already: it is up once its qemu-ga answers, and its clock is then set.
//!
//! On installed Linux systems, `vk-network.service` sets the LAN address before
//! provisioning through vk-agent ([`linux`]). Only machines can use a tap on these systems.
//!
//! A machine service (`x-virtkit.persistent`) keeps its overlays, UEFI variables and identity
//! across starts like `vk run` with `--state-dir`. Persistent bundles use their own disks.
//! The bundle or compose file specifies the CD drives. A machine service skips provisioning
//! and is up when its VMM starts.

mod linux;
mod windows;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::uefi::{Agent, Bundle, GUEST_AGENT_SOCKET};
use vk_ro_img::ChunkDirs;

/// How long a guest has to come up — a generalized Windows image's first boot runs specialize and
/// OOBE — at the start and after each restart its provisioning asks for. Generous: on a
/// loaded host a nested Windows 11 can take most of 15 minutes per boot, and a guest that
/// powers off is noticed within half a minute anyway.
pub const START_TIMEOUT: Duration = Duration::from_secs(45 * 60);

/// How long a guest restored from its snapshot has for its agent to answer: it resumes
/// where it was rather than boots.
const RESUME_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a bundle service has to power off before it is ended, whether its run stops or it is
/// being captured: a domain controller can take minutes to shut down.
pub const STOP_GRACE: Duration = Duration::from_secs(3 * 60);

/// The provisioning's output, in the unit's runtime dir.
pub const PROVISION_LOG: &str = "provision.log";

/// The unit's address on its run's LAN, in its runtime dir: what `vk snapshot --run-dir`
/// records, so a restore can check it gets the same one.
pub const ADDRESS: &str = "address";

/// What a bundle unit boots with when neither its compose `x-virtkit` nor its `vm.json` sizes it.
const DEFAULT_CPUS: u32 = 2;
const DEFAULT_MEM: &str = "4G";

/// Reject services whose `x-virtkit.display.listen` addresses conflict, before any VM starts.
pub fn check_listens<'a>(units: impl Iterator<Item = &'a crate::compose::Unit>) -> Result<()> {
    let mut taken: Vec<(&str, std::net::SocketAddr)> = Vec::new();
    for unit in units {
        let Some(addr) = unit.display.flatten().and_then(|display| display.listen) else {
            continue;
        };
        if let Some((other, theirs)) = taken
            .iter()
            .find(|(_, theirs)| vk_vmm::display::listens_conflict(*theirs, addr))
        {
            bail!(
                "services {other} and {} have conflicting VNC addresses {theirs} and {addr}: \
                 choose a different address or port in `x-virtkit.display.listen`",
                unit.name
            );
        }
        taken.push((&unit.name, addr));
    }
    Ok(())
}

/// Check the service mode against the bundle and any saved state in `state`.
/// A machine requires a state directory so its disks and identity survive the run.
pub fn check(unit: &crate::compose::Unit, state: Option<&Path>) -> Result<()> {
    let crate::compose::Source::Bundle {
        dir,
        machine,
        command,
        ..
    } = &unit.source
    else {
        return Ok(());
    };
    let name = &unit.name;
    let context = || format!("service {name}");
    let mut bundle = Bundle::open(dir).with_context(context)?;
    if let Some(display) = unit.display {
        bundle.set_display(display).with_context(context)?;
    }
    bundle
        .set_cdroms(unit.cdroms.clone(), unit.boot)
        .and_then(|()| open_cdroms(&bundle, *machine))
        .with_context(context)?;
    let manifest = &bundle.manifest;
    if manifest.agent == Agent::VkAgent {
        if unit.tap.is_some() && !machine {
            bail!("service {name}: `x-virtkit.tap` does not apply to a Linux system's bundle yet");
        }
        crate::uefi::check_tap(manifest, unit.tap.as_ref())
            .with_context(|| format!("service {name}: `x-virtkit.tap`"))?;
        if let Some(command) = command {
            linux::argv(Some(command.clone()), None)
                .with_context(|| format!("service {name}: command"))?;
        }
    } else if let Some(crate::compose::HealthTest::Shell(line)) =
        unit.healthcheck.as_ref().map(|c| &c.test)
    {
        // A Windows guest runs a shell-form test from a batch file, which a newline would end.
        crate::winexec::check_line(line, None)
            .with_context(|| format!("service {name}: healthcheck"))?;
    }
    if manifest.persistent && !machine {
        bail!(
            "service {name}: {} is a persistent bundle. Set `persistent: true` under `x-virtkit` \
             in the service definition",
            dir.display()
        );
    }
    if manifest.snapshot.is_some() && *machine {
        bail!(
            "service {name}: {} is a snapshot, which cannot be used with `persistent: true`. To \
             resume the snapshot, remove `persistent` (or `machine`) from the service's \
             `x-virtkit` settings",
            dir.display()
        );
    }
    let kept = state.map(|state| state.join(format!("svc-{name}")));
    match kept {
        Some(kept) if *machine => crate::uefi::check_machine(&kept, &bundle).with_context(context),
        Some(kept) => check_new_machine(&kept).with_context(context),
        None if *machine => bail!(
            "service {name} is a machine, whose state this run would not keep: give the run a \
             `--name` or a `--state-dir`"
        ),
        None => Ok(()),
    }
}

/// Open the service's ISO images. Only persistent bundle services can have CD drives.
fn open_cdroms(bundle: &Bundle, machine: bool) -> Result<Vec<std::fs::File>> {
    if !bundle.manifest.cdroms.is_empty() && !machine {
        bail!(
            "{} lists CD images: set `x-virtkit.persistent: true` on the service to keep its \
             disks across starts",
            bundle.dir.join(crate::uefi::MANIFEST).display()
        );
    }
    bundle.open_cdroms()
}

/// Refuse to overwrite the VM state saved in the runtime dir `dir` when the service starts
/// without `x-virtkit.persistent`. No other copy of that state exists.
fn check_new_machine(dir: &Path) -> Result<()> {
    if dir.join(crate::uefi::MACHINE).exists() && crate::uefi::has_machine_state(dir) {
        bail!(
            "{} contains the saved VM of this service, which starting another VM would overwrite. \
             To reuse the saved VM, set `persistent: true` under `x-virtkit` and keep the bundle \
             it was created from. To discard it, stop the run and remove this directory",
            dir.display()
        );
    }
    Ok(())
}

/// Without a service override, use the memory in `vm.json` or [`DEFAULT_MEM`].
fn manifest_mem(manifest: &crate::uefi::Manifest) -> String {
    manifest
        .mem
        .clone()
        .unwrap_or_else(|| DEFAULT_MEM.to_string())
}

/// Return [`manifest_mem`] for the bundle in `dir`, or `None` if it cannot be read.
/// Starting the service reports the error.
pub(crate) fn bundle_mem(dir: &Path) -> Option<String> {
    Bundle::open(dir).ok().map(|b| manifest_mem(&b.manifest))
}

/// A bundle unit's VMM and boot settings.
pub struct Booted {
    pub child: Child,
    /// Keep the UEFI image open until the VMM exits.
    pub firmware: Option<crate::embed::Resolved>,
    /// Hold disk locks until the VMM exits. A new machine has none.
    pub locks: Vec<std::fs::File>,
    /// Hold what the disks stand on in the host's Windows cache until the VMM exits.
    pub entries: crate::bundle::cache::HeldEntries,
    /// Memory assigned at boot.
    pub mem: String,
    /// Where the guest's health checks run.
    pub health: crate::health::Target,
}

/// Boot the bundle unit `svc` in its runtime dir `dir`, on the switch port `net_port`, as a new
/// machine.
pub fn boot(
    svc: &crate::units::Provisioned,
    dir: &Path,
    net_port: u32,
    gateway: Ipv4Addr,
) -> Result<Booted> {
    boot_as(svc, dir, net_port, gateway, false)
}

/// [`boot`] for a machine service: the machine `dir` kept, or a persistent bundle's own disks.
pub fn boot_machine(
    svc: &crate::units::Provisioned,
    dir: &Path,
    net_port: u32,
    gateway: Ipv4Addr,
) -> Result<Booted> {
    boot_as(svc, dir, net_port, gateway, true)
}

fn boot_as(
    svc: &crate::units::Provisioned,
    dir: &Path,
    net_port: u32,
    gateway: Ipv4Addr,
    machine: bool,
) -> Result<Booted> {
    use std::os::fd::AsRawFd;
    let label = format!("service {}", svc.name);
    let mut bundle = Bundle::open(&svc.ext4)?;
    if let Some(display) = svc.display {
        bundle.set_display(display).with_context(|| label.clone())?;
    }
    // Bind the VNC listener at each service start before changing the VM's state.
    // The VMM inherits the listener and keeps it open until the VM stops.
    let vnc = bundle
        .manifest
        .display
        .and_then(|display| display.listen)
        .map(vk_vmm::display::bind_listener)
        .transpose()
        .with_context(|| label.clone())?;
    let cdroms = bundle
        .set_cdroms(svc.cdroms.clone(), svc.boot)
        .and_then(|()| open_cdroms(&bundle, machine))
        .with_context(|| label.clone())?;
    // Every start, restarts included: the tap may have gone or been taken since the last.
    if let Some(tap) = &svc.tap {
        crate::net::probe_tap(&tap.tap).with_context(|| format!("service {}", svc.name))?;
    }
    let cpus = svc.cpus.or(bundle.manifest.cpus).unwrap_or(DEFAULT_CPUS);
    let mem = svc
        .mem
        .clone()
        .unwrap_or_else(|| manifest_mem(&bundle.manifest));
    crate::uefi::check_restore(
        &bundle.manifest,
        svc.cpus,
        svc.mem.as_deref(),
        Some(svc.addr),
        svc.tap.as_ref(),
    )
    .with_context(|| format!("service {}", svc.name))?;
    crate::uefi::record_tap(dir, svc.tap.as_ref())?;
    let address = dir.join(ADDRESS);
    std::fs::write(&address, svc.addr.to_string())
        .with_context(|| format!("writing {}", address.display()))?;
    let firmware = bundle.manifest.firmware.image()?;
    // A snapshot (`vk run --compose --from-snapshot`) resumes instead of booting.
    let restore = bundle
        .manifest
        .snapshot
        .as_ref()
        .map(|_| bundle.dir.as_path());
    let trim = crate::uefi::trim_spec(dir, &bundle.manifest, svc.reclaim, &mem)
        .with_context(|| label.clone())?;
    let usb =
        crate::uefi::usb_devices(&bundle.manifest, &svc.usb).with_context(|| label.clone())?;
    // Last, as it may merge a kept overlay into its disk for good.
    let crate::uefi::MachineFiles {
        mut disks,
        locks,
        entries,
    } = if machine {
        crate::bundle::build::windows::warn_evaluation(&svc.ext4, &label);
        kept_machine(dir, &bundle, &svc.chunk_dirs).with_context(|| label.clone())?
    } else {
        new_machine(dir, &bundle, &svc.chunk_dirs)?
    };
    let vk_agent = bundle.manifest.agent == Agent::VkAgent;
    if vk_agent {
        let network = crate::diskagent::Network {
            addr: svc.addr,
            prefix: svc.prefix,
            // With a tap, the switch supplies no default route.
            gateway: svc.tap.is_none().then_some(gateway),
        };
        disks.push(
            crate::diskagent::disk(dir, None, Some(&network)).with_context(|| label.clone())?,
        );
    } else {
        // Remove any previous bundle's agent disk so it cannot identify this guest as Linux.
        crate::uefi::remove_files(dir, [crate::diskagent::DISK])?;
    }
    let mut spec = crate::uefi::guest_spec(
        firmware.as_ref(),
        dir,
        &svc.name,
        disks,
        cpus,
        &mem,
        restore,
    )?;
    spec.chunk_dirs = entries.chunk_dirs.clone();
    crate::uefi::machine_spec(&mut spec, dir, &bundle.manifest, trim.as_deref());
    spec.usb = usb;
    crate::uefi::apply_cdroms(&mut spec, &bundle, &cdroms).with_context(|| label.clone())?;
    spec.pass_fds = locks.iter().map(AsRawFd::as_raw_fd).collect();
    crate::uefi::apply_display(&mut spec, dir, &bundle.manifest, vnc.as_ref())
        .with_context(|| label.clone())?;
    // A tap is the first NIC, the switch port the next, which the switch leases without a route.
    spec.net = crate::uefi::tap_net(svc.tap.as_ref());
    spec.nics = crate::vmm::switch_attach(
        &dir.join(crate::units::VSOCK_SOCKET),
        net_port,
        &[svc.addr],
        svc.prefix,
        gateway,
    )
    .nics;
    if vk_agent {
        spec.vsock_ports.push(crate::diskagent::vsock_port(dir));
    }
    let health = health_target(svc, dir, gateway).with_context(|| label.clone())?;
    let vmm = crate::vmm::selected();
    let child = crate::run::spawn_vmm(vmm.as_ref(), &spec, crate::prio::Prio::Normal)?;
    drop((vnc, cdroms));
    if let Some(trim) = trim {
        let socket = dir.join(crate::uefi::GUEST_AGENT_SOCKET);
        crate::guesttrim::trim_when_up(svc.name.clone(), socket, trim, None, child.id());
    }
    // A new machine's tap is configured by its provisioning, a machine's as `vk run` does it.
    // A Linux machine's own network setup configures the tap ([`crate::uefi::check_tap`]).
    if let (true, false, Some(tap)) = (machine, vk_agent, &svc.tap) {
        let hosts = svc.tap_hosts.clone();
        crate::uefi::set_tap_address_when_up(
            label,
            dir.to_path_buf(),
            tap.clone(),
            hosts,
            child.id(),
        );
    }
    Ok(Booted {
        child,
        firmware,
        locks,
        entries,
        mem,
        health,
    })
}

/// Return the machine's files. On first start, write the marker before
/// creating disks so [`crate::uefi::check_machine`] accepts them after a failed boot.
/// On later starts, update the marker only after validating the bundle path
/// against the disks.
fn kept_machine(
    dir: &Path,
    bundle: &Bundle,
    dirs: &ChunkDirs,
) -> Result<crate::uefi::MachineFiles> {
    crate::uefi::check_machine(dir, bundle)?;
    if !crate::uefi::has_machine_state(dir) {
        crate::uefi::keep_machine(dir, bundle)?;
    }
    let files = crate::uefi::machine_files(dir, bundle, false, dirs)?;
    crate::uefi::keep_machine(dir, bundle)?;
    Ok(files)
}

/// Start a new machine every start: remove the previous overlays, generation ID, UUID, UEFI
/// variables and TPM state from `dir`, then recreate the overlays and variable store from
/// `bundle`, unless `dir` keeps a machine ([`check_new_machine`]).
fn new_machine(dir: &Path, bundle: &Bundle, dirs: &ChunkDirs) -> Result<crate::uefi::MachineFiles> {
    check_new_machine(dir)?;
    crate::uefi::remove_files(
        dir,
        [
            crate::uefi::GENERATION_ID,
            crate::uefi::SYSTEM_UUID,
            // A failed start's, which would claim the disks made here.
            crate::uefi::MACHINE,
        ],
    )?;
    // A persistent bundle is refused: its disks are one machine's.
    let mut files = crate::uefi::machine_files(dir, bundle, true, dirs)?;
    files.locks.clear();
    Ok(files)
}

/// Provisioning command in the form the guest OS expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// a Windows command line
    Line(String),
    /// a Linux argument vector
    Argv(Vec<String>),
}

/// What one start's provisioning runs, gathered so it can run without the units lock.
pub struct Provisioning {
    pub name: String,
    pub dir: PathBuf,
    /// the compose `command:`, else the image's `CMD`; `None`: nothing to run
    pub command: Option<Command>,
    pub workdir: Option<String>,
    pub env: Vec<(String, String)>,
    /// The guest is an installed Linux system, provisioned through vk-agent ([`linux`]).
    pub linux: bool,
    /// copied into [`SECRETS_DIR`] before the provisioning runs
    pub secrets: Vec<crate::compose::Secret>,
    /// The service resumes from a snapshot, provisioned already: only its clock is set.
    pub restored: bool,
    /// Its first NIC's tap, configured before provisioning ([`crate::wintap`]), and the
    /// run's names (name, ip) pinned in its hosts file because the tap LAN's resolver
    /// does not know them.
    pub tap: Option<crate::net::TapNet>,
    pub tap_hosts: Vec<(String, String)>,
}

impl Provisioning {
    /// The provisioning of the bundle unit `svc`, whose compose unit is `unit` and runtime dir
    /// `dir`, on the LAN whose gateway is `gateway`.
    pub fn of(
        svc: &crate::units::Provisioned,
        unit: &crate::compose::Unit,
        dir: &Path,
        gateway: Ipv4Addr,
    ) -> Result<Provisioning> {
        let record = crate::bundle::build::provisioning(&svc.ext4)?;
        crate::bundle::build::windows::warn_evaluation(&svc.ext4, &format!("service {}", svc.name));
        let restored = matches!(
            unit.source,
            crate::compose::Source::Bundle { snapshot: true, .. }
        );
        let declared = match &unit.source {
            crate::compose::Source::Bundle { command, .. } => command.clone(),
            // CI builds the service from its Dockerfile.
            _ => unit.command.clone().map(crate::compose::Cmd::List),
        };
        let command = if record.linux {
            linux::argv(declared, record.provision)
                .with_context(|| format!("service {}: command", svc.name))?
                .map(Command::Argv)
        } else {
            // CI has split `command:` into words, so the original Windows command line is lost.
            declared
                .filter(|_| matches!(unit.source, crate::compose::Source::Bundle { .. }))
                .map(|command| command.windows_line())
                .or(record.provision)
                .map(Command::Line)
        };
        // Windows already stores `ENV` variables in the installed system.
        let image = if record.linux { record.env } else { Vec::new() };
        let env = service_env(image, svc, gateway);
        // The provisioning runs from a batch file, as `vk exec --env` does. Its variables and
        // command line are checked here, so a start that cannot run them fails before booting.
        if !record.linux
            && let Some((k, v)) = env.iter().find(|(k, v)| !crate::winexec::valid_var(k, v))
        {
            bail!(
                "service {}: environment {k}={v:?}: a Windows guest's variables cannot hold \
                 quotes or newlines",
                svc.name
            );
        }
        if let Some(Command::Line(line)) = &command {
            crate::winexec::check_line(line, record.workdir.as_deref())?;
        }
        Ok(Provisioning {
            name: svc.name.clone(),
            dir: dir.to_path_buf(),
            command,
            workdir: record.workdir,
            env,
            linux: record.linux,
            secrets: unit.secrets.clone(),
            restored,
            tap: svc.tap.clone(),
            tap_hosts: svc.tap_hosts.clone(),
        })
    }

    /// Wait for the guest, then provision it. Restart Windows up to [`windows::MAX_RESTARTS`] times
    /// if it asks. `running` says whether the guest is still up.
    pub fn run(&self, running: &mut dyn FnMut() -> bool) -> Result<()> {
        let socket = self.dir.join(GUEST_AGENT_SOCKET);
        let log_path = self.dir.join(PROVISION_LOG);
        let label = format!("service {}", self.name);
        let mut log = std::fs::File::create(&log_path)
            .with_context(|| format!("creating {}", log_path.display()))?;
        if self.restored {
            crate::quiet::note!("virtkit: service {}: resuming from its snapshot", self.name);
            // Its setup finished before the snapshot: its agent answering is enough.
            let mut ga =
                crate::qga::Client::connect_while(&socket, RESUME_TIMEOUT, &label, running)
                    .context("the restored guest's agent did not answer")?;
            // It resumes at the time its snapshot was taken.
            if let Err(e) = crate::uefi::set_clock(&mut ga) {
                eprintln!(
                    "virtkit: service {}: warning: its clock is not set, so Kerberos may fail \
                     until it is: {e:#}",
                    self.name
                );
            }
            return Ok(());
        }
        crate::quiet::note!(
            "virtkit: service {}: waiting for {}, then its provisioning (log {})",
            self.name,
            if self.linux { "Linux" } else { "Windows" },
            log_path.display()
        );
        if self.linux {
            let provisioning = linux::Provisioning {
                label: &label,
                dir: &self.dir,
                argv: match &self.command {
                    Some(Command::Argv(argv)) => Some(argv),
                    _ => None,
                },
                workdir: self.workdir.as_deref(),
                env: &self.env,
                secrets: &self.secrets,
            };
            return provisioning.run(&mut log, &log_path, running);
        }
        windows::provision(self, &mut log, &log_path, running)
    }
}

/// Stop the bundle service `name` whose VMM is `child` and runtime dir `dir` as `vk stop` stops a
/// UEFI guest, ending it past [`STOP_GRACE`] ([`crate::uefi::force_off`]), and reap it; `false`
/// if it had to be ended.
pub fn stop(name: &str, child: &mut Child, dir: &Path) -> bool {
    let off = match crate::uefi::power_off_blocking(child, dir, STOP_GRACE) {
        Ok(off) => off.is_some(),
        Err(e) => {
            eprintln!("virtkit: stopping {name}: {e:#}");
            false
        }
    };
    crate::uefi::force_off_blocking(child, dir);
    off
}

/// Provisioning gets the image's `ENV`, then vk's variables, then the service's.
/// The last value for each name wins.
fn service_env(
    image: Vec<(String, String)>,
    svc: &crate::units::Provisioned,
    gateway: Ipv4Addr,
) -> Vec<(String, String)> {
    let mut env = image;
    env.extend([
        ("VK_HOSTNAME".to_string(), svc.hostname.clone()),
        ("VK_IP".to_string(), svc.addr.to_string()),
        ("VK_PREFIX".to_string(), svc.prefix.to_string()),
        ("VK_GATEWAY".to_string(), gateway.to_string()),
    ]);
    env.extend(svc.config.env.iter().cloned());
    env
}

/// Select the health check agent after setting up the agent disk in `dir` for Linux guests.
/// Linux checks use the same environment and `WORKDIR` as provisioning.
fn health_target(
    svc: &crate::units::Provisioned,
    dir: &Path,
    gateway: Ipv4Addr,
) -> Result<crate::health::Target> {
    let Some(addr) = crate::diskagent::addr_if_any(dir) else {
        return Ok(crate::health::Target::GuestAgent(
            dir.join(GUEST_AGENT_SOCKET),
        ));
    };
    let record = crate::bundle::build::provisioning(&svc.ext4)?;
    Ok(crate::health::Target::Agent {
        addr,
        // As provisioning does.
        user: Some(crate::guestexec::GUEST_ROOT.into()),
        env: crate::shexec::environment(&service_env(record.env, svc, gateway)),
        dir: record.workdir,
    })
}

/// Request an in-place reboot in `dir`, without waiting for it. With vk-agent, return `false`
/// if `systemctl` could not be started or failed ([`crate::diskagent::reboot`]).
///
/// For guests without vk-agent, use qemu-ga and return `false` on connection
/// failure or a failed reboot request. A `machine` may run any OS and treats silence
/// after the request as success ([`crate::qga::Client::reboot`]).
pub fn reboot(dir: &Path, machine: bool) -> bool {
    if let Some(addr) = crate::diskagent::addr_if_any(dir) {
        let asked = crate::shutdown::on_own_runtime(move || async move {
            crate::diskagent::reboot(&addr).await
        });
        return matches!(asked.map(|thread| thread.join()), Ok(Ok(Ok(()))));
    }
    crate::qga::Client::connect(&dir.join(GUEST_AGENT_SOCKET), Duration::from_secs(5))
        .and_then(|mut ga| match machine {
            true => ga.reboot(),
            false => ga
                .exec("shutdown.exe", &["/r", "/t", "0"].map(String::from), false)
                .map(drop),
        })
        .is_ok()
}

/// What answers once the guest in `dir` has rebooted. A `machine` may have no agent.
pub fn rebooted_guest(dir: &Path, machine: bool) -> crate::reboot::Guest {
    use crate::reboot::Guest;
    match crate::diskagent::addr_if_any(dir) {
        Some(addr) => Guest::VkAgent(addr),
        None if machine => Guest::Silent,
        None => Guest::GuestAgent(dir.join(GUEST_AGENT_SOCKET)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A project dir of this test's own.
    fn project() -> crate::testtmp::Scratch {
        crate::testtmp::Scratch::dir(format!(
            "vk-winsvc-{}-{}",
            std::process::id(),
            crate::scratch::random_nonce().unwrap()
        ))
    }

    /// Check a service using the supplied `vm.json` and `x-virtkit` settings.
    fn checked(manifest: &str, x_virtkit: &str) -> Result<(), String> {
        let base = project();
        std::fs::create_dir_all(base.join("img")).unwrap();
        std::fs::write(base.join("img").join(crate::uefi::MANIFEST), manifest).unwrap();
        std::fs::write(base.join("img/d"), "").unwrap();
        let yaml = format!("services:\n  s:\n    image: ./img\n    x-virtkit: {{ {x_virtkit} }}\n");
        let units = crate::compose::parse(&yaml, &base, &|_| None, None).unwrap();
        check(&units[0], Some(&base)).map_err(|e| format!("{e:#}"))
    }

    #[test]
    fn two_displays_cannot_listen_on_the_same_port() {
        let base = project();
        std::fs::create_dir_all(base.join("img")).unwrap();
        std::fs::write(base.join("img").join(crate::uefi::MANIFEST), "{}").unwrap();
        let both = |a: &str, b: &str| {
            let service = |name: &str, listen: &str| {
                format!(
                    "  {name}:\n    image: ./img\n    x-virtkit:\n      \
                     display: {{ listen: '{listen}' }}\n"
                )
            };
            let yaml = format!("services:\n{}{}", service("a", a), service("b", b));
            let units = crate::compose::parse(&yaml, &base, &|_| None, None).unwrap();
            check_listens(units.iter()).map_err(|e| format!("{e:#}"))
        };
        both("5901", "5902").unwrap();
        both("127.0.0.1:5901", "127.0.0.2:5901").unwrap();
        both("", "").unwrap();
        for (a, b) in [("5901", "5901"), ("0.0.0.0:5901", "5901")] {
            let err = both(a, b).unwrap_err();
            assert!(err.contains("conflicting VNC addresses"), "{a}, {b}: {err}");
        }
    }

    /// Reject unsupported display settings before building or booting any VM.
    #[test]
    fn a_service_display_needs_a_uefi_bundle_that_boots() {
        let uefi = r#"{"disks": ["d"], "firmware": "uefi", "display": true}"#;
        checked(uefi, "display: { resolution: 1920x1080 }").unwrap();
        checked(uefi, "display: false").unwrap();
        let bios = r#"{"disks": ["d"], "firmware": "bios"}"#;
        checked(bios, "display: false").unwrap();
        let err = checked(bios, "display: true").unwrap_err();
        assert!(err.contains("uses BIOS firmware"), "{err}");
        let snapshot = r#"{"disks": ["d"], "firmware": "uefi", "snapshot": {"addr": null}}"#;
        let err = checked(snapshot, "display: true").unwrap_err();
        assert!(err.contains("contains a memory snapshot"), "{err}");
    }

    /// Reject CD settings the service cannot use.
    #[test]
    fn a_service_has_cd_drives_only_as_a_machine() {
        let plain = r#"{"disks": ["d"], "firmware": "uefi"}"#;
        // Use the fixture's disk file `d` as a stand-in for an ISO.
        let with_cd = r#"{"disks": ["d"], "firmware": "uefi", "cdroms": ["d"], "boot": "cdrom"}"#;
        checked(with_cd, "persistent: true").unwrap();
        checked(plain, "persistent: true, cdroms: [./img/d], boot: cdrom").unwrap();
        // An empty CD list overrides the bundle's CD boot setting and selects disk boot.
        checked(with_cd, "persistent: true, cdroms: []").unwrap();
        for (manifest, settings, why) in [
            (
                with_cd,
                "persistent: false",
                "set `x-virtkit.persistent: true`",
            ),
            (
                plain,
                "persistent: true, boot: cdrom",
                "without an ISO image",
            ),
            (
                plain,
                "persistent: true, cdroms: [./no.iso]",
                "no.iso: No such file",
            ),
        ] {
            let err = checked(manifest, settings).unwrap_err();
            assert!(err.contains(why), "{settings}: {err}");
        }
    }

    /// The provisioning of the service `dc` that `compose` declares over a bundle whose image's
    /// `CMD` is `cmd /c image.cmd`.
    fn provisioning_of(compose: &str) -> Result<Provisioning> {
        provisioning_in(&project(), compose)
    }

    /// [`provisioning_of`], for the project in `base`.
    fn provisioning_in(base: &Path, compose: &str) -> Result<Provisioning> {
        let record = serde_json::json!({
            "version": 1,
            "key": "c".repeat(64),
            "shell": [],
            "env": [],
            "workdir": r"C:\vk",
            "provision": "cmd /c image.cmd",
        });
        provisioning_from(base, &record, compose)
    }

    /// Like [`provisioning_in`] with a supplied layer `record`. Name the bundle in the
    /// service unless `compose` specifies `build:`, as in CI.
    fn provisioning_from(
        base: &Path,
        record: &serde_json::Value,
        compose: &str,
    ) -> Result<Provisioning> {
        with_service(base, record, compose, |svc, unit| {
            Provisioning::of(svc, unit, Path::new("/run/dc"), GATEWAY)
        })
    }

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 1);

    /// Call `with` on the service of [`provisioning_from`].
    fn with_service<T>(
        base: &Path,
        record: &serde_json::Value,
        compose: &str,
        with: impl FnOnce(&crate::units::Provisioned, &crate::compose::Unit) -> Result<T>,
    ) -> Result<T> {
        let bundle = base.join(format!("win-{}", crate::scratch::random_nonce().unwrap()));
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join(crate::uefi::MANIFEST), "{}").unwrap();
        std::fs::write(bundle.join("layer.json"), record.to_string()).unwrap();
        let source = match compose.contains("build:") {
            true => String::new(),
            false => format!(
                "    image: ./{}\n",
                bundle.file_name().unwrap().to_str().unwrap()
            ),
        };
        let yaml = format!("services:\n  dc:\n{source}{compose}");
        let parsed = crate::compose::parse(&yaml, base, &|_| None, None);
        let result = parsed.and_then(|units| {
            let unit = &units[0];
            let svc = crate::units::provisioned(
                unit,
                bundle.clone(),
                crate::compose::merged_config(&Default::default(), unit),
                crate::units::Siting {
                    gateway: GATEWAY,
                    prefix: 24,
                    slot: 0,
                    extra_ips: Vec::new(),
                },
                None,
            )?;
            with(&svc, unit)
        });
        let _ = std::fs::remove_dir_all(&bundle);
        result
    }

    #[test]
    fn a_provisioning_runs_the_image_cmd_with_the_vk_variables_first() {
        let p = provisioning_of("    environment:\n      DOMAIN: corp\n").unwrap();
        assert_eq!(p.command, Some(Command::Line("cmd /c image.cmd".into())));
        assert_eq!(p.workdir.as_deref(), Some(r"C:\vk"));
        let names: Vec<_> = p.env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            ["VK_HOSTNAME", "VK_IP", "VK_PREFIX", "VK_GATEWAY", "DOMAIN"]
        );
        assert_eq!(p.env[0].1, "dc");
        assert_eq!(p.env[3].1, "192.168.127.1");
    }

    #[test]
    fn the_service_environment_comes_after_the_vk_variables_and_its_command_replaces_cmd() {
        let p = provisioning_of(
            "    command: powershell -File C:\\vk\\dc.ps1\n    environment:\n      VK_HOSTNAME: other\n",
        )
        .unwrap();
        let line = r"powershell -File C:\vk\dc.ps1";
        assert_eq!(p.command, Some(Command::Line(line.into())));
        // The batch file sets them in order: the service's value wins.
        let hostnames: Vec<_> = p
            .env
            .iter()
            .filter(|(k, _)| k == "VK_HOSTNAME")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(hostnames, ["dc", "other"]);
    }

    #[test]
    fn a_linux_system_runs_its_image_cmd_in_a_shell_and_a_command_as_docker_splits_it() {
        let record = |provision: serde_json::Value| {
            serde_json::json!({
                "version": 1,
                "key": "c".repeat(64),
                "shell": ["/bin/sh", "-c"],
                "env": [["SITE", "paris"]],
                "workdir": "/srv",
                "linux": true,
                "provision": provision,
            })
        };
        let image = record("setup --first && echo \"done\"".into());
        let argv = |record: &serde_json::Value, compose: &str| {
            let p = provisioning_from(&project(), record, compose).unwrap();
            assert!(p.linux);
            assert_eq!(p.workdir.as_deref(), Some("/srv"));
            match p.command {
                Some(Command::Argv(argv)) => Some(argv),
                None => None,
                line => panic!("{line:?}"),
            }
        };
        let words = |words: &[&str]| Some(words.iter().map(|w| w.to_string()).collect());
        assert_eq!(
            argv(&image, ""),
            words(&["/bin/sh", "-c", "setup --first && echo \"done\""])
        );
        assert_eq!(
            argv(&image, "    command: setup 'two words'\n"),
            words(&["setup", "two words"])
        );
        assert_eq!(
            argv(&image, "    command: [\"sh\", \"-c\", \"a; b\"]\n"),
            words(&["sh", "-c", "a; b"])
        );
        // As in Docker, an empty command suppresses the image's CMD.
        assert_eq!(argv(&image, "    command: []\n"), None);
        assert_eq!(argv(&record(serde_json::Value::Null), ""), None);
        // No batch file carries its variables.
        let p = provisioning_from(
            &project(),
            &image,
            "    environment:\n      TEXT: \"a \\\"b\\\"\\nc\"\n",
        )
        .unwrap();
        assert_eq!(p.env.last().unwrap().1, "a \"b\"\nc");
        // The image's `ENV` comes first, as in Docker.
        assert_eq!(p.env[0], ("SITE".to_string(), "paris".to_string()));
    }

    #[test]
    fn a_healthcheck_a_batch_file_cannot_carry_is_refused_for_windows_alone() {
        let base = project();
        std::fs::create_dir_all(base.join("img")).unwrap();
        let checked = |manifest: &str, more: &str| {
            std::fs::write(base.join("img").join(crate::uefi::MANIFEST), manifest).unwrap();
            std::fs::write(base.join("img/d"), "").unwrap();
            let yaml = format!(
                "services:\n  s:\n    image: ./img\n    healthcheck:\n      test: \"a\\nb\"\n{more}"
            );
            let units = crate::compose::parse(&yaml, &base, &|_| None, None).unwrap();
            check(&units[0], None).map_err(|e| format!("{e:#}"))
        };
        let linux = r#"{"disks": ["d"], "agent": "vk-agent", "firmware": "bios"}"#;
        let err = checked(r#"{"disks": ["d"], "firmware": "uefi"}"#, "").unwrap_err();
        assert!(err.contains("newlines"), "{err}");
        checked(linux, "").unwrap();
        let tap = "    x-virtkit:\n      tap: { name: vktap0, mac: '52:54:00:00:00:01' }\n";
        let err = checked(linux, tap).unwrap_err();
        assert!(err.contains("x-virtkit.tap"), "{err}");
    }

    /// CI supplies the Linux service through `build:`.
    #[test]
    fn a_built_linux_service_runs_its_command_else_the_image_cmd() {
        let base = project();
        let record = serde_json::json!({
            "version": 1,
            "key": "c".repeat(64),
            "shell": ["/bin/sh", "-c"],
            "env": [],
            "linux": true,
            "provision": "image cmd",
        });
        let run = |command: &str| {
            let compose = format!("    build: .\n{command}");
            let p = provisioning_from(&base, &record, &compose).unwrap();
            match p.command {
                Some(Command::Argv(argv)) => argv,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(run("    command: setup 'a b'\n"), ["setup", "a b"]);
        assert_eq!(run(""), ["/bin/sh", "-c", "image cmd"]);
    }

    #[test]
    fn a_linux_service_that_could_not_start_is_refused_before_any_build() {
        let base = project();
        std::fs::create_dir_all(base.join("img")).unwrap();
        std::fs::write(base.join("img/d"), "").unwrap();
        let checked = |agent: &str, more: &str| {
            let manifest = format!(r#"{{"disks": ["d"], "agent": "{agent}", "firmware": "bios"}}"#);
            std::fs::write(base.join("img").join(crate::uefi::MANIFEST), manifest).unwrap();
            let yaml = format!("services:\n  s:\n    image: ./img\n{more}");
            let units = crate::compose::parse(&yaml, &base, &|_| None, None).unwrap();
            check(&units[0], Some(&base)).map_err(|e| format!("{e:#}"))
        };
        let unbalanced = "    command: setup 'a\n";
        let err = checked("vk-agent", unbalanced).unwrap_err();
        assert!(
            err.contains("service s: command") && err.contains("unterminated quote"),
            "{err}"
        );
        // Windows takes the line as written.
        checked("qemu-ga", unbalanced).unwrap();
        checked("vk-agent", "    command: setup 'a b'\n").unwrap();

        let tap = |ip: &str| {
            format!(
                "    x-virtkit:\n      persistent: true\n      \
                 tap: {{ name: vktap0, mac: '52:54:00:00:00:01'{ip} }}\n"
            )
        };
        let fixed = tap(", ip: 192.168.77.10/24, gw: 192.168.77.1, dns: [192.168.77.1]");
        let err = checked("vk-agent", &fixed).unwrap_err();
        assert!(err.contains("static tap address"), "{err}");
        checked("vk-agent", &tap("")).unwrap();
        checked("qemu-ga", &fixed).unwrap();
    }

    #[test]
    fn a_linux_health_check_sees_what_the_provisioning_does() {
        use crate::health::Target;
        let base = project();
        let dir = base.join("svc-dc");
        std::fs::create_dir_all(&dir).unwrap();
        let record = serde_json::json!({
            "version": 1,
            "key": "c".repeat(64),
            "shell": ["/bin/sh", "-c"],
            "env": [["SITE", "paris"], ["PORT", "80"]],
            "workdir": "/srv",
            "linux": true,
            "provision": null,
        });
        let target = || {
            let compose = "    environment:\n      PORT: 8080\n";
            with_service(&base, &record, compose, |svc, _| {
                health_target(svc, &dir, GATEWAY)
            })
            .unwrap()
        };
        assert!(matches!(target(), Target::GuestAgent(_)));
        std::fs::write(dir.join(crate::diskagent::DISK), "").unwrap();
        let Target::Agent { user, env, dir, .. } = target() else {
            panic!("the guest runs vk-agent");
        };
        assert_eq!(user.as_deref(), Some(crate::guestexec::GUEST_ROOT));
        assert_eq!(dir.as_deref(), Some("/srv"));
        for var in ["SITE=paris", "VK_GATEWAY=192.168.127.1", "PORT=8080"] {
            assert!(env.iter().any(|v| v == var), "{var}: {env:?}");
        }
        assert!(!env.contains(&"PORT=80".to_string()), "{env:?}");
    }

    #[test]
    fn a_service_on_a_tap_takes_it_to_its_provisioning() {
        let p = provisioning_of(
            "    x-virtkit:\n      tap: { name: vktap0, mac: '52:54:00:00:00:01', \
             ip: 192.168.77.10/24, gw: 192.168.77.1, dns: [192.168.77.1] }\n",
        )
        .unwrap();
        let tap = p.tap.unwrap();
        assert_eq!(
            (tap.tap.as_str(), tap.mac.as_str()),
            ("vktap0", "52:54:00:00:00:01")
        );
        assert_eq!(
            tap.addr.unwrap().0,
            Ipv4Addr::new(192, 168, 77, 10),
            "its static address"
        );
        assert!(provisioning_of("").unwrap().tap.is_none());
    }

    #[test]
    fn a_variable_a_batch_file_cannot_carry_is_refused_before_booting() {
        let Err(err) = provisioning_of("    environment:\n      PASS: 'a\"b'\n") else {
            panic!("a quote in a variable is refused");
        };
        assert!(format!("{err:#}").contains("cannot hold quotes"), "{err:#}");
    }

    #[test]
    fn a_secret_reaches_the_provisioning_of_a_windows_service() {
        let base = project();
        std::fs::write(base.join("pw.txt"), "s3cret").unwrap();
        let p = provisioning_in(
            &base,
            "    secrets: [pw]\nsecrets:\n  pw:\n    file: ./pw.txt\n",
        )
        .unwrap();
        assert_eq!(
            p.secrets,
            [crate::compose::Secret {
                target: "pw".into(),
                file: base.join("./pw.txt"),
            }]
        );
    }

    #[test]
    fn a_machine_is_rebooted_by_its_agent_whatever_its_os() {
        use crate::qga::testutil::{TempDir, agent_socket, synced};
        let dir = TempDir::new(&format!(
            "winsvc-reboot-{}",
            crate::scratch::random_nonce().unwrap()
        ));
        let (seen, asked) = std::sync::mpsc::channel();
        agent_socket(
            &dir.0.join(GUEST_AGENT_SOCKET),
            move |request| match request["execute"].as_str() {
                Some("guest-sync-delimited") => synced(request),
                _ => {
                    let _ = seen.send(request.clone());
                    Vec::new()
                }
            },
        );
        assert!(reboot(&dir.0, true));
        let asked = asked.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(asked["execute"], "guest-shutdown");
        assert_eq!(asked["arguments"]["mode"], "reboot");
        // An agent that refuses leaves it to a hard reset.
        std::fs::remove_file(dir.0.join(GUEST_AGENT_SOCKET)).unwrap();
        agent_socket(
            &dir.0.join(GUEST_AGENT_SOCKET),
            |request| match request["execute"].as_str() {
                Some("guest-sync-delimited") => synced(request),
                _ => b"{\"error\": {\"class\": \"CommandNotFound\", \"desc\": \"no\"}}\n".to_vec(),
            },
        );
        assert!(!reboot(&dir.0, true));
    }

    /// Start a vk-agent for the guest in `dir` that reads one command, sends `replies` and hangs
    /// up. The thread returns the command.
    fn agent_replying(
        dir: &Path,
        replies: Vec<vk_core::messages::Message>,
    ) -> std::thread::JoinHandle<vk_core::messages::CmdExec> {
        use futures::{SinkExt, StreamExt};
        use vk_core::addr::SocketAddr;
        let SocketAddr::VsockAuto { path, port } = crate::diskagent::addr(dir) else {
            panic!("the agent is dialled over vsock");
        };
        let socket = vk_core::net::hybrid_socket(&path, port);
        let _ = std::fs::remove_file(&socket);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listeners = {
            let _in = rt.enter();
            vk_core::net::listen(&SocketAddr::Unix(socket)).unwrap()
        };
        std::thread::spawn(move || {
            rt.block_on(async {
                let (mut stream, mut sink) = listeners.accept().await.unwrap();
                let asked = stream.next().await.unwrap().unwrap();
                for reply in replies {
                    sink.send(reply).await.unwrap();
                }
                match asked {
                    vk_core::messages::Message::CmdExec(cmd) => cmd,
                    other => panic!("{other:?}"),
                }
            })
        })
    }

    #[test]
    fn a_reboot_that_cuts_its_own_command_off_is_accepted() {
        use vk_core::messages::{CmdResult, Message};
        let dir = project();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(crate::diskagent::DISK), "").unwrap();
        assert!(!reboot(&dir, true), "nothing listens");
        fn started(code: Option<i32>, signal: Option<i32>) -> Vec<Message> {
            vec![
                Message::StartOK,
                Message::ExecDone(CmdResult { code, signal }),
            ]
        }
        fn refused() -> Vec<Message> {
            let msg = "no systemctl".into();
            vec![Message::StartErr { msg }]
        }
        type Replies = fn() -> Vec<Message>;
        let cases: [(&str, Replies, bool, bool); 6] = [
            ("not started", refused, false, false),
            ("lost before it started", Vec::new, false, false),
            ("exited 0", || started(Some(0), None), true, true),
            ("exited 1", || started(Some(1), None), false, false),
            ("killed", || started(None, Some(libc::SIGTERM)), true, false),
            ("lost", || vec![Message::StartOK], true, false),
        ];
        // Whether each accepts a reboot and a power-off.
        for (what, replies, accepted, off) in cases {
            let agent = agent_replying(&dir, replies());
            assert_eq!(reboot(&dir, true), accepted, "{what}");
            let asked = agent.join().unwrap();
            assert_eq!(asked.name, "systemctl");
            assert_eq!(asked.args, ["--no-block", "reboot"]);

            // A stop asks again until the guest accepts or is off.
            let agent = agent_replying(&dir, replies());
            let addr = crate::diskagent::addr(&dir);
            let asked = crate::shutdown::on_own_runtime(move || async move {
                crate::diskagent::power_off(&addr).await
            });
            assert_eq!(asked.unwrap().join().unwrap().is_ok(), off, "{what}");
            assert_eq!(agent.join().unwrap().args, ["--no-block", "poweroff"]);
        }
    }

    /// A scratch dir of `test`'s own, with a bundle whose `vm.json` is `manifest` in `img` and
    /// an empty runtime dir `run`.
    fn bundle(test: &str, manifest: &str) -> crate::testtmp::Scratch {
        let base = crate::testtmp::Scratch::path(format!(
            "vk-winsvc-{test}-{}",
            crate::scratch::random_nonce().unwrap()
        ));
        std::fs::create_dir_all(base.join("img")).unwrap();
        std::fs::create_dir_all(base.join("run")).unwrap();
        std::fs::write(base.join("img").join(crate::uefi::MANIFEST), manifest).unwrap();
        std::fs::write(base.join("img/d"), vec![0u8; 1 << 20]).unwrap();
        base
    }

    /// A first start that fails once it has made disks leaves them to the machine's next start.
    #[test]
    fn a_machine_whose_first_start_failed_starts_again() {
        // A child another test forks meanwhile would hold a lock on.
        if crate::testutil::rerun_alone(
            "bundle::service::tests::a_machine_whose_first_start_failed_starts_again",
        ) {
            return;
        }
        let base = bundle(
            "machine-retry",
            r#"{"firmware": "uefi", "disks": ["d"], "uefi_vars": "vars.fd"}"#,
        );
        let (dir, img) = (base.join("run"), Bundle::open(&base.join("img")).unwrap());
        assert!(
            kept_machine(&dir, &img, &ChunkDirs::default()).is_err(),
            "no variables to copy"
        );
        assert!(dir.join("disk0.qcow2").exists());
        let vars = vec![0u8; crate::uefi::UEFI_VARS_LEN as usize];
        std::fs::write(base.join("img/vars.fd"), vars).unwrap();
        kept_machine(&dir, &img, &ChunkDirs::default()).unwrap();

        // Failed before it made any, it claims nothing of the new machine started next.
        let other = base.join("other");
        std::fs::create_dir(&other).unwrap();
        crate::uefi::keep_machine(&other, &img).unwrap();
        new_machine(&other, &img, &ChunkDirs::default()).unwrap();
        assert!(!other.join(crate::uefi::MACHINE).exists());
        assert!(
            kept_machine(&other, &img, &ChunkDirs::default()).is_err(),
            "not a machine's disks"
        );
    }

    /// Only a persistent bundle's machine follows it to another path: another's disks are
    /// overlays over the path they were made on.
    #[test]
    fn a_machine_follows_a_persistent_bundle_only() {
        // A child another test forks meanwhile would hold a lock on.
        if crate::testutil::rerun_alone(
            "bundle::service::tests::a_machine_follows_a_persistent_bundle_only",
        ) {
            return;
        }
        for persistent in [false, true] {
            let base = bundle(
                "machine-moved",
                &format!(r#"{{"firmware": "uefi", "disks": ["d"], "persistent": {persistent}}}"#),
            );
            let dir = base.join("run");
            let start = |img: &str| {
                kept_machine(
                    &dir,
                    &Bundle::open(&base.join(img)).unwrap(),
                    &ChunkDirs::default(),
                )
                .map(drop)
            };
            let copy = |from: &str, to: &str| {
                std::fs::create_dir(base.join(to)).unwrap();
                for file in [crate::uefi::MANIFEST, "d"] {
                    std::fs::copy(base.join(from).join(file), base.join(to).join(file)).unwrap();
                }
            };
            start("img").unwrap();
            std::fs::rename(base.join("img"), base.join("moved")).unwrap();
            let moved = start("moved").map_err(|e| format!("{e:#}"));
            assert_eq!(moved.is_ok(), persistent, "{moved:?}");
            if let Err(e) = moved {
                assert!(e.contains("if its bundle has moved, put it back"), "{e}");
                // Put back as a copy, another inode: the refused start recorded nothing.
                copy("moved", "img");
                start("img").unwrap();
            }
            // A copy is another bundle until its path is recorded.
            copy("moved", "copy");
            let e = format!("{:#}", start("copy").unwrap_err());
            assert_eq!(e.contains("write its new path"), persistent, "{e}");
            assert_eq!(e.contains("put it back"), !persistent, "{e}");
            let copy = Bundle::open(&base.join("copy")).unwrap().dir;
            std::fs::write(
                dir.join(crate::uefi::MACHINE),
                copy.to_str().unwrap().to_owned() + "\n",
            )
            .unwrap();
            assert_eq!(start("copy").is_ok(), persistent);
        }
    }

    #[test]
    fn a_bundle_that_cannot_be_the_service_asked_for_is_refused_with_the_way_out() {
        let checked = |manifest: &str, machine: bool, kept: bool| {
            let base = bundle("check", manifest);
            let yaml = format!(
                "services:\n  m:\n    image: ./img\n    x-virtkit: {{ machine: {machine} }}\n"
            );
            let units = crate::compose::parse(&yaml, &base, &|_| None, None).unwrap();
            let state = base.join("run");
            check(&units[0], kept.then_some(state.as_path())).map_err(|e| format!("{e:#}"))
        };
        let plain = r#"{"firmware": "uefi", "disks": ["d"]}"#;
        let persistent = r#"{"firmware": "uefi", "disks": ["d"], "persistent": true}"#;
        let snapshot = r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": null}}"#;
        checked(plain, false, false).unwrap();
        checked(plain, true, true).unwrap();
        checked(persistent, true, true).unwrap();
        checked(snapshot, false, false).unwrap();
        let err = checked(persistent, false, true).unwrap_err();
        assert!(
            err.contains("Set `persistent: true` under `x-virtkit`"),
            "{err}"
        );
        let err = checked(snapshot, true, true).unwrap_err();
        assert!(err.contains("is a snapshot"), "{err}");
        let err = checked(persistent, true, false).unwrap_err();
        assert!(err.contains("--state-dir"), "{err}");
    }

    #[test]
    fn a_kept_machine_is_not_replaced_by_a_new_one() {
        let base = bundle("kept", r#"{"firmware": "uefi", "disks": ["d"]}"#);
        let (img, dir) = (Bundle::open(&base.join("img")).unwrap(), base.join("run"));
        crate::uefi::machine_files(&dir, &img, false, &ChunkDirs::default()).unwrap();
        crate::uefi::keep_machine(&dir, &img).unwrap();
        std::fs::write(dir.join(crate::uefi::SYSTEM_UUID), "kept").unwrap();
        let Err(err) = new_machine(&dir, &img, &ChunkDirs::default()) else {
            panic!("a new machine replaced the one kept");
        };
        assert!(
            format!("{err:#}").contains("`persistent: true` under `x-virtkit`"),
            "{err:#}"
        );
        assert!(dir.join("disk0.qcow2").exists());
        assert!(dir.join(crate::uefi::SYSTEM_UUID).exists());
    }

    #[test]
    fn a_new_start_drops_the_last_machines_variable_store_and_ids() {
        let base = crate::testtmp::Scratch::path(format!(
            "vk-winsvc-new-{}",
            crate::scratch::random_nonce().unwrap()
        ));
        let (img, dir) = (base.join("img"), base.join("run"));
        std::fs::create_dir_all(&img).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            img.join(crate::uefi::MANIFEST),
            r#"{"firmware": "uefi", "disks": ["d"]}"#,
        )
        .unwrap();
        std::fs::write(img.join("d"), vec![0u8; 1 << 20]).unwrap();
        for kept in [
            crate::uefi::UEFI_VARS,
            crate::uefi::GENERATION_ID,
            crate::uefi::SYSTEM_UUID,
        ] {
            std::fs::write(dir.join(kept), "last start's").unwrap();
        }
        let files = new_machine(&dir, &Bundle::open(&img).unwrap(), &ChunkDirs::default()).unwrap();
        assert_eq!(files.disks.len(), 1);
        // The bundle has no store of its own: the boot makes one from the empty template.
        assert!(!dir.join(crate::uefi::UEFI_VARS).exists());
        assert!(!dir.join(crate::uefi::GENERATION_ID).exists());
        assert!(!dir.join(crate::uefi::SYSTEM_UUID).exists());
    }
}
