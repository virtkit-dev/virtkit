//! Windows compose services: a unit whose `image:` is a bundle directory — what `vk build`
//! makes of a Windows Dockerfile — boots as a UEFI guest on the run's LAN instead of a Linux
//! microVM.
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
//! it once more, up to [`MAX_RESTARTS`] times.
//!
//! A service started from its snapshot (`vk run --compose --from-snapshot`) resumes instead of
//! booting, provisioned already: it is up once its qemu-ga answers, and its clock is then set.
//!
//! A bundle of an installed Linux system is provisioned through its vk-agent instead
//! ([`linux`]).
//!
//! A machine service (`x-virtkit.machine`) keeps its overlays, UEFI variables and identity
//! across starts like `vk run` with `--state-dir`. Persistent bundles use their own disks.
//! The service skips provisioning and is up when its VMM starts.

mod linux;

use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use vk_ro_img::ChunkDirs;

use crate::uefi::{Agent, Bundle, GUEST_AGENT_SOCKET};

/// How long Windows has to come up — a generalized image's first boot runs specialize and
/// OOBE — at the start and after each restart its provisioning asks for. Generous: on a
/// loaded host a nested Windows 11 can take most of 15 minutes per boot, and a guest that
/// powers off is noticed within half a minute anyway.
pub const START_TIMEOUT: Duration = Duration::from_secs(45 * 60);

/// How long a guest restored from its snapshot has for its agent to answer: it resumes
/// where it was rather than boots.
const RESUME_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a Windows service has to power off before it is ended: a domain controller can
/// take minutes to shut down.
pub const STOP_GRACE: Duration = Duration::from_secs(3 * 60);

/// How many restarts one start's provisioning may ask for.
const MAX_RESTARTS: u32 = 4;

pub use crate::compose::SECRETS_DIR;

/// The provisioning's output, in the unit's runtime dir.
pub const PROVISION_LOG: &str = "provision.log";

/// The unit's address on its run's LAN, in its runtime dir: what `vk snapshot --run-dir`
/// records, so a restore can check it gets the same one.
pub const ADDRESS: &str = "address";

/// What a bundle unit boots with when neither its compose `x-virtkit` nor its `vm.json` sizes it.
const DEFAULT_CPUS: u32 = 2;
const DEFAULT_MEM: &str = "4G";

/// Check the service mode against the bundle and any saved state in `state`.
/// A machine requires a state directory so its disks and identity survive the run.
pub fn check(unit: &crate::compose::Unit, state: Option<&Path>) -> Result<()> {
    let crate::compose::Source::Bundle { dir, machine, .. } = &unit.source else {
        return Ok(());
    };
    let name = &unit.name;
    let context = || format!("service {name}");
    let bundle = Bundle::open(dir).with_context(context)?;
    let manifest = &bundle.manifest;
    if manifest.agent == Agent::VkAgent {
        if unit.tap.is_some() && !machine {
            bail!("service {name}: `x-virtkit.tap` does not apply to a Linux system's bundle yet");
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
            "service {name}: {}: a persistent bundle's disks are its one machine's: give the \
             service `x-virtkit.machine: true`",
            dir.display()
        );
    }
    if manifest.snapshot.is_some() && *machine {
        bail!(
            "service {name}: {} is a snapshot, which resumes with its disks as it was taken: it \
             cannot be a machine (`x-virtkit.machine`), which keeps them",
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

/// Refuse to start a new machine over the one the runtime dir `dir` keeps
/// (`x-virtkit.machine`): it is its only copy.
fn check_new_machine(dir: &Path) -> Result<()> {
    if dir.join(crate::uefi::MACHINE).exists() && crate::uefi::has_machine_state(dir) {
        bail!(
            "{} keeps the machine the service was (`x-virtkit.machine`), which a new one would \
             replace: set it back, or with the run stopped, remove the directory",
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
    pub entries: crate::wincache::HeldEntries,
    /// Memory assigned at boot.
    pub mem: String,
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
    let bundle = Bundle::open(&svc.ext4)?;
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
        crate::winbuild::warn_evaluation(&svc.ext4, &label);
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
    spec.pass_fds = locks.iter().map(AsRawFd::as_raw_fd).collect();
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
    let vmm = crate::vmm::selected();
    let child = crate::run::spawn_vmm(vmm.as_ref(), &spec, crate::prio::Prio::Normal)?;
    if let Some(trim) = trim {
        let socket = dir.join(crate::uefi::GUEST_AGENT_SOCKET);
        crate::guesttrim::trim_when_up(svc.name.clone(), socket, trim, None, child.id());
    }
    // A new machine's tap is configured by its provisioning, a machine's as `vk run` does it.
    // Linux machines configure the tap in the guest.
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
        let record = crate::winbuild::provisioning(&svc.ext4)?;
        crate::winbuild::warn_evaluation(&svc.ext4, &format!("service {}", svc.name));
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
        let mut env = if record.linux { record.env } else { Vec::new() };
        env.extend([
            ("VK_HOSTNAME".to_string(), svc.hostname.clone()),
            ("VK_IP".to_string(), svc.addr.to_string()),
            ("VK_PREFIX".to_string(), svc.prefix.to_string()),
            ("VK_GATEWAY".to_string(), gateway.to_string()),
        ]);
        env.extend(svc.config.env.iter().cloned());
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

    /// Wait for Windows to come up, then run the provisioning, restarting Windows as often as
    /// it asks. `running` says whether the guest is still up.
    pub fn run(&self, running: &mut dyn FnMut() -> bool) -> Result<()> {
        let socket = self.dir.join(GUEST_AGENT_SOCKET);
        let console = self.dir.join(crate::run::CONSOLE_LOG);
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
        let mut ga = crate::uefi::wait_started(&socket, &console, START_TIMEOUT, &label, running)?;
        if let Some(tap) = &self.tap {
            crate::wintap::configure(&mut ga, tap, &self.tap_hosts)
                .with_context(|| format!("service {}", self.name))?;
        }
        self.put_secrets(&mut ga)?;
        let Some(Command::Line(command)) = &self.command else {
            return Ok(());
        };
        let mut restarts = 0;
        loop {
            let code = crate::winexec::exec_command_line(
                &mut ga,
                command,
                &self.env,
                self.workdir.as_deref(),
                false,
                &mut log,
            )?;
            match code {
                0 => return Ok(()),
                3010 | crate::winexec::RESTART_INITIATED if restarts < MAX_RESTARTS => {
                    restarts += 1;
                    writeln!(log, "virtkit: exit {code}: restarting Windows")?;
                    crate::winexec::restart(&mut ga, code, running)?;
                    ga = crate::uefi::wait_started(
                        &socket,
                        &console,
                        START_TIMEOUT,
                        &label,
                        running,
                    )
                    .context("Windows did not come back after the restart")?;
                }
                3010 | crate::winexec::RESTART_INITIATED => bail!(
                    "service {}: its provisioning still asks for a restart after {MAX_RESTARTS}",
                    self.name
                ),
                code => bail!(
                    "service {}: its provisioning exited {code}\n{}",
                    self.name,
                    crate::run::tail(&log_path, 20)
                ),
            }
        }
    }

    /// Copy the service's secrets into a fresh [`SECRETS_DIR`] that only SYSTEM and
    /// administrators can read or own. `C:\ProgramData` lets every user create in it and read
    /// what it holds, so whatever stands at that path (a directory a user made, or a junction
    /// to one) is removed first, and the new directory drops its inherited entries before any
    /// secret goes in; the files inherit the rest. Any step failing fails the start.
    fn put_secrets(&self, ga: &mut crate::qga::Client) -> Result<()> {
        use crate::winexec::{cmd, run_program};
        if self.secrets.is_empty() {
            return Ok(());
        }
        // `rd` may exit 0 having removed nothing; `mkdir` then fails on what is left.
        let code = cmd(
            ga,
            &["if", "exist", SECRETS_DIR, "rd", "/s", "/q", SECRETS_DIR],
        )?;
        if code != 0 {
            bail!("removing the old {SECRETS_DIR}: rd exited {code}");
        }
        let code = cmd(ga, &["mkdir", SECRETS_DIR])?;
        if code != 0 {
            bail!("mkdir {SECRETS_DIR} exited {code}");
        }
        // SIDs, not names, which Windows translates. `/setowner` is a form of its own.
        let restrict: [&[&str]; 2] = [
            &[
                SECRETS_DIR,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "/Q",
            ],
            &[SECRETS_DIR, "/setowner", "*S-1-5-32-544", "/Q"],
        ];
        for args in restrict {
            let code = run_program(ga, "icacls.exe", args)?;
            if code != 0 {
                bail!(
                    "restricting {SECRETS_DIR} to SYSTEM and administrators: icacls exited {code}"
                );
            }
        }
        for secret in &self.secrets {
            let file = std::fs::File::open(&secret.file)
                .with_context(|| format!("reading {}", secret.file.display()))?;
            crate::winexec::write_from(ga, &format!(r"{SECRETS_DIR}\{}", secret.target), file)
                .with_context(|| format!("copying the secret {} in", secret.target))?;
        }
        Ok(())
    }
}

/// Stop the Windows service `name` whose VMM is `child` and runtime dir `dir` as `vk stop` stops a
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

/// Select the health check agent for the bundle service running in `dir`.
pub fn health_target(dir: &Path) -> crate::health::Target {
    match crate::diskagent::addr_if_any(dir) {
        Some(addr) => crate::health::Target::Agent { addr, user: None },
        None => crate::health::Target::GuestAgent(dir.join(GUEST_AGENT_SOCKET)),
    }
}

/// Request an in-place reboot through vk-agent or qemu-ga in `dir`. Return `false` on connection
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
        let provisioning = parsed.and_then(|units| {
            let unit = &units[0];
            let svc = crate::units::provisioned(
                unit,
                bundle.clone(),
                crate::compose::merged_config(&Default::default(), unit),
                crate::units::Siting {
                    gateway: Ipv4Addr::new(192, 168, 127, 1),
                    prefix: 24,
                    slot: 0,
                    extra_ips: Vec::new(),
                },
                None,
            )?;
            Provisioning::of(
                &svc,
                unit,
                Path::new("/run/dc"),
                Ipv4Addr::new(192, 168, 127, 1),
            )
        });
        let _ = std::fs::remove_dir_all(&bundle);
        provisioning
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
        // As in Docker, an empty command is none.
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

    /// The Linux system of a CI job's service, whose source is a `build:`.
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
    fn a_health_check_goes_to_the_agent_the_guest_was_given() {
        let dir = project();
        std::fs::create_dir_all(&dir).unwrap();
        let target = || health_target(&dir);
        assert!(matches!(target(), crate::health::Target::GuestAgent(_)));
        std::fs::write(dir.join(crate::diskagent::DISK), "").unwrap();
        assert!(matches!(target(), crate::health::Target::Agent { .. }));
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

    /// Run [`Provisioning::put_secrets`] against an agent whose program exit codes come from
    /// `exit(command_line)`; return the result, command lines run and guest files opened.
    fn put_secrets_with(
        exit: impl Fn(&str) -> i32 + Send + 'static,
    ) -> (Result<()>, Vec<String>, Vec<String>) {
        use crate::qga::testutil::{client, synced};
        use std::sync::{Arc, Mutex};
        let dir = crate::testtmp::Scratch::dir(format!(
            "vk-winsvc-put-{}",
            crate::scratch::random_nonce().unwrap()
        ));
        std::fs::write(dir.join("pw.txt"), "s3cret").unwrap();
        let runs = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::new(Mutex::new(Vec::new()));
        let (seen_runs, seen_opened) = (runs.clone(), opened.clone());
        let mut ga = client(move |request| {
            let args = &request["arguments"];
            let reply = match request["execute"].as_str() {
                Some("guest-sync-delimited") => return synced(request),
                Some("guest-exec") => {
                    let mut line = vec![args["path"].as_str().unwrap().to_string()];
                    line.extend(
                        args["arg"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|a| a.as_str().unwrap().to_string()),
                    );
                    let mut runs = seen_runs.lock().unwrap();
                    runs.push(line.join(" "));
                    serde_json::json!({ "pid": runs.len() })
                }
                Some("guest-exec-status") => {
                    let line =
                        &seen_runs.lock().unwrap()[args["pid"].as_u64().unwrap() as usize - 1];
                    serde_json::json!({ "exited": true, "exitcode": exit(line) })
                }
                Some("guest-file-open") => {
                    let path = args["path"].as_str().unwrap().to_string();
                    seen_opened.lock().unwrap().push(path);
                    serde_json::json!(1)
                }
                Some("guest-file-write") => serde_json::json!({ "count": 6, "eof": false }),
                _ => serde_json::json!({}),
            };
            format!("{}\n", serde_json::json!({ "return": reply })).into_bytes()
        });
        let p = Provisioning {
            name: "dc".into(),
            dir: dir.to_path_buf(),
            command: None,
            workdir: None,
            env: Vec::new(),
            linux: false,
            secrets: vec![crate::compose::Secret {
                target: "join".into(),
                file: dir.join("pw.txt"),
            }],
            restored: false,
            tap: None,
            tap_hosts: Vec::new(),
        };
        let result = p.put_secrets(&mut ga);
        drop(dir);
        let runs = runs.lock().unwrap().clone();
        let opened = opened.lock().unwrap().clone();
        (result, runs, opened)
    }

    #[test]
    fn secrets_go_into_a_fresh_directory_only_system_and_administrators_can_read() {
        let (result, runs, opened) = put_secrets_with(|_| 0);
        result.unwrap();
        let dir = SECRETS_DIR;
        assert_eq!(
            runs,
            [
                format!("cmd.exe /d /v:off /c if exist {dir} rd /s /q {dir}"),
                format!("cmd.exe /d /v:off /c mkdir {dir}"),
                format!(
                    "icacls.exe {dir} /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F \
                     *S-1-5-32-544:(OI)(CI)F /Q"
                ),
                format!("icacls.exe {dir} /setowner *S-1-5-32-544 /Q"),
            ]
        );
        assert_eq!(opened, [format!(r"{dir}\join")]);
    }

    #[test]
    fn no_secret_is_copied_unless_every_step_succeeds() {
        for failing in [" rd ", "mkdir", "/grant:r", "/setowner"] {
            let fail = move |line: &str| i32::from(line.contains(failing));
            let (result, _, opened) = put_secrets_with(fail);
            assert!(result.is_err(), "{failing}");
            assert!(opened.is_empty(), "{failing}");
        }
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
            "winsvc::tests::a_machine_whose_first_start_failed_starts_again",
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
        if crate::testutil::rerun_alone("winsvc::tests::a_machine_follows_a_persistent_bundle_only")
        {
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
        assert!(err.contains("x-virtkit.machine: true"), "{err}");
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
        assert!(format!("{err:#}").contains("x-virtkit.machine"), "{err:#}");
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
