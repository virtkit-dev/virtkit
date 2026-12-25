//! The service manager: a set of declared compose units, started/stopped on
//! demand over the virtctl control protocol (`vk_core::fleetctl`). The owner
//! (`run`) declares every unit up front — image materialized, address
//! assigned — and the manager boots/kills them; the control server answers
//! requests on the owner's per-port control socket, so only its guest reaches
//! the control plane, and on a host-only socket beside it for `vk` itself.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use anyhow::{Context, Result};
use vk_core::addr::SocketAddr;
use vk_core::fleetctl::{Frame, Reply, Request, UnitStatus};

/// A declared service unit, its runtime dir (sockets/overlay/console), its running
/// VMM child (if started), and the socket-forward children backing its socket volumes.
struct UnitState {
    svc: crate::units::Provisioned,
    dir: PathBuf,
    /// The compose unit behind this service — its build recipe + overrides, so a
    /// profiled-down service can be built on demand the first time it is started.
    unit: crate::compose::Unit,
    child: Option<Child>,
    /// How the last VMM exited, once reaped; cleared by the next start.
    exited: Option<std::process::ExitStatus>,
    aux: Vec<Child>,
    /// Reference on the build-tier base a `build:` unit overlays, held while the unit runs so
    /// the idle GC never evicts a base under a live overlay: its build's, dropped on stop. The
    /// images provisioning resolved are held by it, or by what it handed the references to.
    guard: Option<crate::cachelock::Guard>,
    /// The UEFI firmware a bundle unit's VMM boots, held while it runs (an embedded copy is
    /// a memfd).
    firmware: Option<crate::embed::Resolved>,
    /// The locks on a machine unit's disks, held while its VMM runs.
    locks: Vec<std::fs::File>,
    /// What a bundle unit's disks stand on in the host's Windows cache, held as `locks` are.
    entries: Option<crate::bundle::cache::HeldEntries>,
    /// Memory assigned at the last bundle boot. `vm.json` may change while the VMM runs.
    booted_mem: Option<String>,
    /// Bundle boot count: provisioning runs without the units lock and must not drive
    /// a guest replaced by a later start.
    boots: u64,
    /// Where a bundle's health checks run, as of its last boot.
    health: Option<crate::health::Target>,
    /// Its healthcheck has passed since it started: a later dependent does not probe again.
    healthy: bool,
    /// How many times it was asked to stop: a start waiting on its dependencies gives up once
    /// this changes.
    stops: u64,
}

impl UnitState {
    fn booted_bundle(&mut self, booted: crate::bundle::service::Booted) {
        self.child = Some(booted.child);
        self.exited = None;
        self.firmware = booted.firmware;
        self.locks = booted.locks;
        self.entries = Some(booted.entries);
        self.booted_mem = Some(booted.mem);
        self.health = Some(booted.health);
        self.healthy = false;
        self.boots += 1;
    }

    /// Memory for the current or next boot. `None` only if the bundle is needed and unreadable.
    fn mem(&self) -> Option<String> {
        if self.child.is_some() && self.booted_mem.is_some() {
            return self.booted_mem.clone();
        }
        self.svc.mem.clone().or_else(|| match &self.unit.source {
            crate::compose::Source::Bundle { .. } => {
                crate::bundle::service::bundle_mem(&self.svc.ext4)
            }
            _ => Some(crate::units::DEFAULT_MEM.into()),
        })
    }
}

type UnitsGuard<'a> = std::sync::MutexGuard<'a, HashMap<String, UnitState>>;

/// The two roots a [`Manager`] works from, named rather than positional: passing them the wrong
/// way round would file a run's registry corrections under a cache root, which reads the same
/// either way at the call site.
pub struct ManagerDirs {
    /// the shared cache root a `build:` unit materializes into
    pub cache: PathBuf,
    /// the run's own directory, the key its VM-registry entry is filed under — so a service
    /// this manager builds on demand can correct the image that entry names (`vms`). `None`
    /// for a run that files no entry: an unpinned one, whose state does not outlive it.
    pub run: Option<PathBuf>,
    /// the `vk dev` primary's state directory for [`Request::Endpoints`]. Other runs
    /// leave this `None` and refuse the request.
    pub dev_state: Option<PathBuf>,
}

/// The manager owns the declared service units. Because `units::boot_unit` is synchronous,
/// the lock is held only during synchronous boot and stop operations, never across an await.
/// Requests run off the runtime threads because a stop can hold the lock through
/// `shutdown::STOP_GRACE` (`bundle::service::STOP_GRACE` for bundles) and forced shutdown.
pub struct Manager {
    kernel: PathBuf,
    net_port: u32,
    gateway: Ipv4Addr,
    /// the vk-agent every service boot's initramfs carries (the owner holds the
    /// embedded-asset handle this path stays valid through)
    agent: PathBuf,
    /// the builder wiring (cache, build args, embedded kernel/agent) for building a
    /// profiled-down `build:` service on demand at its first start
    build: crate::units::BuildOpts,
    /// the roots this manager works from
    dirs: ManagerDirs,
    /// how long a base may sit idle before the on-demand build path's GC evicts it
    idle: std::time::Duration,
    /// how long a control-plane start waits for the service's agent to answer
    boot_timeout: std::time::Duration,
    units: Mutex<HashMap<String, UnitState>>,
    /// [`Self::stop_all`] sets this to block new starts.
    ending: AtomicBool,
    starts: Mutex<Starts>,
    /// Announces the end of a start.
    start_ended: Condvar,
}

/// The starts under way ([`Manager::start_streamed`]).
#[derive(Default)]
struct Starts {
    running: usize,
    /// Cancels current and newly registered builds during shutdown.
    cancelled: Option<crate::termclean::CancelledBuilds>,
}

/// Counts one active start until dropped.
struct Starting<'a>(&'a Manager);

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        let mut starts = self.0.starts_guard();
        starts.running -= 1;
        if starts.running == 0 {
            starts.cancelled = None;
        }
        self.0.start_ended.notify_all();
    }
}

/// Allow cancelled builds time to unwind after shutdown. Base image pulls and waits for
/// another process's pull or build ignore cancellation and may outlast this grace.
const STARTS_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

impl Manager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kernel: PathBuf,
        net_port: u32,
        gateway: Ipv4Addr,
        agent: PathBuf,
        build: crate::units::BuildOpts,
        dirs: ManagerDirs,
        idle: std::time::Duration,
        boot_timeout: std::time::Duration,
        units: impl IntoIterator<Item = (crate::units::Provisioned, PathBuf, crate::compose::Unit)>,
    ) -> Manager {
        Manager {
            kernel,
            net_port,
            gateway,
            agent,
            build,
            dirs,
            idle,
            boot_timeout,
            units: Mutex::new(
                units
                    .into_iter()
                    .map(|(svc, dir, unit)| {
                        (
                            svc.name.clone(),
                            UnitState {
                                svc,
                                dir,
                                unit,
                                child: None,
                                exited: None,
                                aux: Vec::new(),
                                guard: None,
                                firmware: None,
                                locks: Vec::new(),
                                entries: None,
                                booted_mem: None,
                                boots: 0,
                                health: None,
                                healthy: false,
                                stops: 0,
                            },
                        )
                    })
                    .collect(),
            ),
            ending: AtomicBool::new(false),
            starts: Mutex::default(),
            start_ended: Condvar::new(),
        }
    }

    fn starts_guard(&self) -> std::sync::MutexGuard<'_, Starts> {
        self.starts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a start in, unless the run is ending.
    fn starting(&self) -> Option<Starting<'_>> {
        let mut starts = self.starts_guard();
        if self.ending.load(Ordering::SeqCst) {
            return None;
        }
        starts.running += 1;
        Some(Starting(self))
    }

    /// Lock the units map, recovering the guard even when a previous holder panicked. Every
    /// request already runs on its own task whose panic is caught into a `Reply::err`, but a
    /// panic under this lock would otherwise poison it and turn every *later* request into a
    /// failure until the whole run restarts. The map is a set of independent unit entries, so
    /// serving on from the recovered state beats bricking the control plane.
    fn units_guard(&self) -> UnitsGuard<'_> {
        self.units.lock().unwrap_or_else(|e| self.recover(e))
    }

    /// [`Self::units_guard`] without blocking: `None` while another request holds the lock.
    fn try_units_guard(&self) -> Option<UnitsGuard<'_>> {
        match self.units.try_lock() {
            Ok(u) => Some(u),
            Err(std::sync::TryLockError::WouldBlock) => None,
            Err(std::sync::TryLockError::Poisoned(e)) => Some(self.recover(e)),
        }
    }

    fn recover<'a>(&self, e: std::sync::PoisonError<UnitsGuard<'a>>) -> UnitsGuard<'a> {
        // Report recovery once and clear the poison so later requests lock normally.
        eprintln!("virtkit: recovered the units lock a panicking request had poisoned");
        self.units.clear_poison();
        e.into_inner()
    }

    /// Number of declared units.
    pub fn declared(&self) -> usize {
        self.units_guard().len()
    }

    /// Return a single reply. `Start`/`Restart` discard build progress and reply after spawning
    /// the VMM, without waiting for the agent. `handle_control` routes them to `stream_start`
    /// instead, which streams build progress and waits for the agent. `Reboot` replies once the
    /// guest was asked; `handle_control` routes it to `reboot_and_wait` instead.
    pub fn handle(&self, req: Request) -> Reply {
        match req {
            Request::List => self.list(),
            Request::Status { unit } => self.status(&unit),
            Request::Start { unit } => self.start(&unit),
            Request::StartCached { unit } => self.start_streamed(&unit, None, true),
            Request::Stop { unit } => self.stop(&unit),
            Request::Restart { unit } => {
                let _ = self.stop(&unit);
                self.start(&unit)
            }
            Request::Reboot { unit } => match self.reboot(&unit) {
                Ok(_) => Reply::ok(format!("rebooting {unit}")),
                Err(refused) => refused,
            },
            Request::Logs { unit, lines } => self.logs(&unit, lines),
            Request::Endpoints => self.endpoints(),
        }
    }

    /// The endpoints of the `vk dev` environment, from its state directory alone.
    fn endpoints(&self) -> Reply {
        let Some(dir) = &self.dirs.dev_state else {
            return Reply::err("this VM is not the primary of a `vk dev` environment");
        };
        match crate::devendpoints::recorded_views(dir)
            .and_then(|views| serde_json::to_value(views).context("encoding the endpoints"))
        {
            Ok(rows) => Reply::endpoints(rows),
            Err(e) => Reply::err(format!("{e:#}")),
        }
    }

    fn list(&self) -> Reply {
        let mut u = self.units_guard();
        let mut names: Vec<String> = u.keys().cloned().collect();
        names.sort();
        let units = names
            .iter()
            .map(|n| unit_status(n, u.get_mut(n).unwrap()))
            .collect();
        Reply::list(units)
    }

    fn status(&self, name: &str) -> Reply {
        let mut u = self.units_guard();
        match u.get_mut(name) {
            Some(st) => Reply::list(vec![unit_status(name, st)]),
            None => Reply::err(format!("no such unit {name:?}")),
        }
    }

    pub fn start(&self, name: &str) -> Reply {
        self.start_streamed(name, None, false)
    }

    /// Start a service and send build progress to `sink` when supplied. An `image:` unit
    /// was pulled at provisioning. A `build:` unit reuses a fresh image or materializes
    /// one on demand. In cached mode, a miss returns [`Reply::not_built`] before building.
    /// The build runs outside the units lock so `list` and `status` can proceed. The
    /// per-stage pull lock lets concurrent starts share one build-tier entry. Reacquire
    /// the units lock for boot.
    pub fn start_streamed(
        &self,
        name: &str,
        sink: Option<crate::build::ProgressSink>,
        cached: bool,
    ) -> Reply {
        let ending = || Reply::err(format!("starting {name}: the run is ending"));
        let Some(_starting) = self.starting() else {
            return ending();
        };
        // Snapshot the unit under the lock, then release it for the (possibly long) build.
        let (unit, stops) = {
            let mut u = self.units_guard();
            // Recheck under the lock. If shutdown took it first, the snapshot below would
            // already include its increment of `stops`.
            if self.ending.load(Ordering::SeqCst) {
                return ending();
            }
            let Some(st) = u.get_mut(name) else {
                return Reply::err(format!("no such unit {name:?}"));
            };
            if state_of(st) == "running" {
                return Reply::ok(format!("{name} already running ({})", st.svc.ip));
            }
            (st.unit.clone(), st.stops)
        };
        // Check for missing external volumes and host data directories before waiting or building.
        if let Err(e) = crate::compose::check_named_volumes(std::slice::from_ref(&unit), &[true]) {
            return Reply::err(format!("starting {name}: {e:#}"));
        }
        if let Err(e) = crate::bundle::service::check(&unit, self.dirs.run.as_deref()) {
            return Reply::err(format!("starting {name}: {e:#}"));
        }
        // Wait for dependency health or completion without the lock so `list`/`status`
        // can answer meanwhile.
        if let Err(e) = self.wait_dependencies(&unit, stops) {
            return Reply::err(format!("starting {name}: {e:#}"));
        }

        // A `build:` unit materializes into the shared build tier (lock released for the
        // build) — a fresh stage returns instantly; an `image:` unit was already pulled.
        let built_image = if matches!(unit.source, crate::compose::Source::Build { .. }) {
            match crate::units::ensure_unit_build_sync(
                &unit,
                &self.dirs.cache,
                self.idle,
                &self.build,
                sink,
                cached,
            ) {
                Ok(built) => Some(built),
                Err(e) if cached && crate::build::not_cached(&e) => {
                    return Reply::not_built(format!("{name} is not built: {e:#}"));
                }
                Err(e) => return Reply::err(format!("building {name}: {e:#}")),
            }
        } else {
            None
        };
        // Still outside the units lock: the registry write fsyncs, and the whole point of
        // releasing that lock for the build is that `list`/`status` never wait on file I/O.
        // Recording the address before the boot adopts it is safe either way: the entry this
        // build settled on is the one a boot of this unit uses from here on.
        if let (Some((ext4, _, _)), Some(run)) = (&built_image, &self.dirs.run) {
            crate::vms::note_service_image(run, name, ext4);
        }

        // Re-take the lock for the boot; re-check running in case a concurrent start won.
        let mut u = self.units_guard();
        let Some(st) = u.get_mut(name) else {
            return Reply::err(format!("no such unit {name:?}"));
        };
        if st.stops != stops {
            return Reply::err(format!("starting {name}: stopped meanwhile"));
        }
        if state_of(st) == "running" {
            // A concurrent start won: dropping `built_image` here releases the reference this
            // one took, which is right — the winner holds its own on the same entry.
            return Reply::ok(format!("{name} already running ({})", st.svc.ip));
        }
        if st.unit.source.is_machine() {
            return match self.boot_machine(st) {
                Ok(()) => Reply::ok(format!("started {name} ({})", st.svc.ip)),
                Err(e) => Reply::err(format!("starting {name}: {e:#}")),
            };
        }
        if let crate::compose::Source::Bundle { .. } = &st.unit.source {
            // Booted under the lock, provisioned without it: minutes, during which
            // `list`/`status` must still answer.
            let ip = st.svc.ip.clone();
            let booted = self.boot_windows(st);
            drop(u);
            return match booted {
                Ok((provisioning, boot)) => self.provision_windows(name, &ip, &provisioning, boot),
                Err(e) => Reply::err(format!("starting {name}: {e:#}")),
            };
        }
        // The base stays referenced for the unit's running lifetime, so the idle GC never
        // evicts it under this live overlay. A `build:` unit carries its guard straight from
        // the build that just promoted its entry (see `ensure_unit_build_sync`) — there is no
        // gap, between that promotion and here, in which the entry sat unreferenced. An
        // `image:` unit's is held since provisioning resolved it, as its kernel image's is.
        let guard = built_image.map(|(ext4, config, guard)| {
            // Boot the entry the build reports, with the config it carries: both are known
            // only after the build, and the address provisioning predicted can key elsewhere
            // (see `ensure_unit_build_sync`).
            st.svc.ext4 = ext4;
            st.svc.config = config;
            guard
        });
        let booted = crate::units::boot_unit(
            &st.svc,
            &st.dir,
            &self.kernel,
            &self.agent,
            self.net_port,
            self.gateway,
        );
        match booted {
            Ok((child, aux)) => {
                let ip = st.svc.ip.clone();
                st.child = Some(child);
                st.exited = None;
                st.healthy = false;
                st.aux = aux;
                st.guard = guard;
                Reply::ok(format!("started {name} ({ip})"))
            }
            Err(e) => Reply::err(format!("starting {name}: {e:#}")),
        }
    }

    /// Boot the machine unit `st`, up once its VMM runs: nothing is provisioned in it.
    fn boot_machine(&self, st: &mut UnitState) -> Result<()> {
        let booted =
            crate::bundle::service::boot_machine(&st.svc, &st.dir, self.net_port, self.gateway)?;
        st.booted_bundle(booted);
        Ok(())
    }

    /// Boot bundle unit `st` and return its provisioning and boot number.
    fn boot_windows(
        &self,
        st: &mut UnitState,
    ) -> Result<(crate::bundle::service::Provisioning, u64)> {
        let provisioning =
            crate::bundle::service::Provisioning::of(&st.svc, &st.unit, &st.dir, self.gateway)?;
        let booted = crate::bundle::service::boot(&st.svc, &st.dir, self.net_port, self.gateway)?;
        st.booted_bundle(booted);
        Ok((provisioning, st.boots))
    }

    /// Provision boot `boot` of bundle unit `name`, then reply. Failure leaves the guest
    /// running, as for a Linux unit whose agent never answers.
    fn provision_windows(
        &self,
        name: &str,
        ip: &str,
        provisioning: &crate::bundle::service::Provisioning,
        boot: u64,
    ) -> Reply {
        match provisioning.run(&mut || self.boot_running(name, boot)) {
            Ok(()) => Reply::ok(format!("started {name} ({ip})")),
            Err(e) => Reply::err(format!("starting {name}: {e:#}")),
        }
    }

    /// Whether `name` still runs boot `boot`. Provisioning must not drive
    /// a replacement guest from a later stop and start.
    fn boot_running(&self, name: &str, boot: u64) -> bool {
        // As in `still_running`: a busy lock's holder is the one changing the state. So while a
        // stop or restart holds it (a stop, up to its grace), this boot still reads as running
        // and the provisioning keeps waiting on a guest that is going; the first check after
        // the lock frees sees it gone.
        let Some(mut u) = self.try_units_guard() else {
            return true;
        };
        u.get_mut(name)
            .is_some_and(|st| st.boots == boot && state_of(st) == "running")
    }

    /// Point each recorded service at the image it booted. The registry entry is filed after
    /// the run's eager starts, and every `build:` sibling materializes at its first start
    /// (`build_compose_images` builds only the primary) — so those adoptions happen before
    /// there is an entry for [`crate::vms::note_service_image`] to correct, and are folded in
    /// here instead. Later, control-plane starts go through that function.
    pub fn refresh_service_images(&self, entries: &mut [crate::vms::ServiceEntry]) {
        let units = self.units_guard();
        for e in entries {
            if let Some(st) = units.get(&e.name)
                && let Some(recipe) = e.stale_recipe.as_mut()
            {
                recipe.root_ext4 = st.svc.ext4.clone();
            }
        }
    }

    /// Wait for the unit's agent to answer on its exec channel at `dir`. The VMM binds the
    /// socket only once guest vsock is up; replying earlier lets `exec` race its creation.
    /// Images with `EXPOSE`d ports delay the channel until those ports accept connections,
    /// which the CI executor also relies on when waiting for services.
    async fn wait_ready(&self, name: &str, dir: &Path) -> Result<()> {
        // Bundle starts wait for provisioning. Machines are ready when their VMM starts.
        if self.is_bundle(name) {
            return Ok(());
        }
        let console = dir.join(crate::run::CONSOLE_LOG);
        let still_up = || std::future::ready(self.still_running(name, &console));
        match crate::vms::await_agent(&unit_addr(dir), self.boot_timeout, still_up).await? {
            // A service that runs to completion powers its guest off, possibly before the
            // agent answers a probe; the start did what was asked.
            crate::vms::AgentWait::Answered | crate::vms::AgentWait::Ended => Ok(()),
            // Leave the unit running: a slow guest may still come up.
            crate::vms::AgentWait::TimedOut(e) => anyhow::bail!(
                "{name} not ready after {}s ({e}); it is still running\n{}",
                self.boot_timeout.as_secs(),
                crate::run::tail(&console, 20)
            ),
        }
    }

    /// Wait for what `unit` waits on in its dependencies (`depends_on` conditions): their
    /// healthcheck passing, or their run to complete successfully. Gives up once `unit` is
    /// stopped meanwhile (`vk service stop`, compose down), as `stops` then changes.
    fn wait_dependencies(&self, unit: &crate::compose::Unit, stops: u64) -> Result<()> {
        let cancelled = || {
            self.units_guard()
                .get(&unit.name)
                .is_none_or(|st| st.stops != stops)
        };
        for (dependency, condition) in &unit.wait_for {
            match condition {
                crate::compose::Condition::Healthy => {
                    crate::quiet::note!(
                        "virtkit: service {}: waiting for {dependency} to be healthy",
                        unit.name
                    );
                    self.wait_healthy(dependency, &cancelled)?;
                }
                crate::compose::Condition::CompletedSuccessfully => {
                    crate::quiet::note!(
                        "virtkit: service {}: waiting for {dependency} to complete",
                        unit.name
                    );
                    self.wait_completed(dependency, &cancelled)?;
                }
            }
        }
        Ok(())
    }

    /// Probe `name`'s healthcheck until it passes, or fails `retries` times in a row past its
    /// start period, which runs from now: vk does not know when the service itself is ready to
    /// be checked, and a dependent waits only once its dependency has started.
    fn wait_healthy(&self, name: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let (check, target, console) = {
            let mut u = self.units_guard();
            let st = u
                .get_mut(name)
                .with_context(|| format!("no such unit {name:?}"))?;
            match state_of(st) {
                "running" if st.healthy => return Ok(()),
                "running" => {}
                _ if st.exited.is_none() => anyhow::bail!("{name} was not started"),
                _ => anyhow::bail!("{name} ended before it was healthy"),
            }
            let check = st
                .unit
                .healthcheck
                .clone()
                .with_context(|| format!("{name} declares no healthcheck to be healthy by"))?;
            let target = match st.unit.source {
                crate::compose::Source::Bundle { .. } => st
                    .health
                    .clone()
                    .with_context(|| format!("{name} was not started"))?,
                // The agent runs the test in the service's environment.
                _ => crate::health::Target::Agent {
                    addr: unit_addr(&st.dir),
                    user: st.unit.user.clone(),
                    env: Vec::new(),
                    dir: None,
                },
            };
            (check, target, st.dir.join(crate::run::CONSOLE_LOG))
        };
        let started = std::time::Instant::now();
        let mut failures = 0;
        loop {
            if !self.still_running(name, &console)? {
                anyhow::bail!("{name} ended before it was healthy");
            }
            let failure = match crate::health::probe(&target, &check.test, check.timeout) {
                Ok(0) => {
                    if let Some(st) = self.units_guard().get_mut(name) {
                        st.healthy = true;
                    }
                    return Ok(());
                }
                Ok(code) => format!("exit code {code}"),
                Err(e) => format!("{e:#}"),
            };
            failures = crate::health::count_failure(&check, failures, started.elapsed())
                .with_context(|| {
                    format!(
                        "{name} is unhealthy: {} failed checks in a row, the last: {failure}",
                        check.retries
                    )
                })?;
            pause(check.interval, cancelled)?;
        }
    }

    /// Wait until `name`'s guest has ended, successfully: a job service's run. A Linux guest
    /// powers off the same way whatever its service returned, so its success is the exit code
    /// its agent logged.
    fn wait_completed(&self, name: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        loop {
            {
                let mut u = self.units_guard();
                let st = u
                    .get_mut(name)
                    .with_context(|| format!("no such unit {name:?}"))?;
                if state_of(st) != "running" {
                    let windows = matches!(st.unit.source, crate::compose::Source::Bundle { .. });
                    let console = st.dir.join(crate::run::CONSOLE_LOG);
                    return match st.exited {
                        Some(status) if status.success() && windows => Ok(()),
                        Some(status) if status.success() => match service_exit_code(&console) {
                            Some(0) => Ok(()),
                            Some(code) => anyhow::bail!("{name} exited with code {code}"),
                            None => anyhow::bail!("{name} ended with no exit code logged"),
                        },
                        Some(status) => {
                            anyhow::bail!("{name}: {}", crate::run::vmm_failure(&console, status))
                        }
                        None => anyhow::bail!("{name} was not started"),
                    };
                }
            }
            pause(std::time::Duration::from_millis(500), cancelled)?;
        }
    }

    /// Whether `name` refers to a bundle service, including a machine.
    fn is_bundle(&self, name: &str) -> bool {
        self.units_guard()
            .get(name)
            .is_some_and(|st| matches!(st.unit.source, crate::compose::Source::Bundle { .. }))
    }

    /// [`Self::wait_ready`]'s check between probes: `Ok(false)` once `name`'s VMM has exited
    /// cleanly (its guest powered off), an error once it stopped any other way.
    fn still_running(&self, name: &str, console: &Path) -> Result<bool> {
        // Never block on the lock: a stop holds it for up to `shutdown::STOP_GRACE`, which
        // must not stall a runtime worker. A busy lock skips this round's state check; its
        // holder is the one changing the state.
        let Some(mut u) = self.try_units_guard() else {
            return Ok(true);
        };
        let st = u
            .get_mut(name)
            .with_context(|| format!("no such unit {name:?}"))?;
        if state_of(st) == "running" {
            return Ok(true);
        }
        if st.exited.is_some_and(|status| status.success()) {
            return Ok(false);
        }
        anyhow::bail!(
            "{name} stopped before its agent answered\n{}",
            crate::run::tail(console, 20)
        )
    }

    /// Power off a unit's guest, then kill and reap its VMM and helpers. Hold the units lock
    /// for up to `shutdown::STOP_GRACE` (`bundle::service::STOP_GRACE` for a bundle unit) so
    /// another start cannot race the stopping guest for its overlay and sockets.
    pub fn stop(&self, name: &str) -> Reply {
        let mut u = self.units_guard();
        let Some(st) = u.get_mut(name) else {
            return Reply::err(format!("no such unit {name:?}"));
        };
        let was_running = state_of(st) == "running";
        st.stops += 1;
        // Why the guest was killed, if it was.
        let mut killed = None;
        if let Some(mut child) = st.child.take() {
            // SIGTERM resumes a bundle unit before the power-button press.
            // The agent needs a running guest.
            if let crate::compose::Source::Bundle { .. } = &st.unit.source {
                if !crate::bundle::service::stop(name, &mut child, &st.dir) {
                    killed = Some("the guest did not power off".to_string());
                }
            } else {
                crate::vmmctl::thaw(&crate::vmm::vm_control_socket(&st.dir));
                killed = crate::shutdown::power_off_then_kill(&mut [(
                    name,
                    &unit_addr(&st.dir),
                    &mut child,
                )])
                .pop()
                .map(|(_, why)| why);
            }
        }
        // tear down the unit's socket forwards, if any
        for mut a in st.aux.drain(..) {
            let _ = a.kill();
            let _ = a.wait();
        }
        // release the built base's reference now the overlay is gone
        st.guard = None;
        st.firmware = None;
        st.locks.clear();
        st.entries = None;
        Reply::ok(match (was_running, killed) {
            (false, _) => format!("{name} not running"),
            (true, None) => format!("stopped {name}"),
            (true, Some(why)) => format!("stopped {name} (killed: {why})"),
        })
    }

    /// Reboot a unit's guest in place: ask its agent to reboot (vk-agent over vsock, or a
    /// bundle's qemu-ga), else hard-reset through the VMM keeper (SIGUSR1). The VM process — and
    /// so the unit's pid — stays put; the guest comes back on the same disks. Unlike `Restart`,
    /// no image rebuild. [`Self::wait_rebooted`] then waits for the guest.
    fn reboot(&self, name: &str) -> std::result::Result<Rebooting, Reply> {
        let mut u = self.units_guard();
        let Some(st) = u.get_mut(name) else {
            return Err(Reply::err(format!("no such unit {name:?}")));
        };
        if state_of(st) != "running" {
            return Err(Reply::err(format!("{name} not running")));
        }
        let Some(child) = st.child.as_ref() else {
            return Err(Reply::err(format!("{name} not running")));
        };
        let control = crate::vmm::vm_control_socket(&st.dir);
        let mut boot = crate::reboot::Boot::current(&control);
        crate::vmmctl::thaw(&control);
        let asked = match st.unit.source {
            crate::compose::Source::Bundle { machine, .. } => {
                crate::bundle::service::reboot(&st.dir, machine)
            }
            _ => crate::shutdown::request_reboot(&unit_addr(&st.dir)),
        };
        if !asked {
            // The VM may have restarted during the request: wait for the boot after the reset.
            boot = crate::reboot::Boot::current(&control);
            crate::shutdown::hard_reset(child);
        }
        let (guest, limit) = match st.unit.source {
            crate::compose::Source::Bundle { machine, .. } => (
                crate::bundle::service::rebooted_guest(&st.dir, machine),
                crate::bundle::service::STOP_GRACE + crate::bundle::service::START_TIMEOUT,
            ),
            _ => (
                crate::reboot::Guest::VkAgent(unit_addr(&st.dir)),
                crate::shutdown::STOP_GRACE + self.boot_timeout,
            ),
        };
        Ok(Rebooting {
            asked,
            pid: child.id(),
            console: st.dir.join(crate::run::CONSOLE_LOG),
            boot,
            guest,
            limit,
        })
    }

    /// Wait for the guest of `name` to come back from `rebooting`, then reply.
    async fn wait_rebooted(&self, name: &str, rebooting: &Rebooting) -> Reply {
        let same_vmm = || {
            if let Some(u) = self.try_units_guard()
                && let Some(child) = u.get(name).and_then(|st| st.child.as_ref())
                && child.id() != rebooting.pid
            {
                anyhow::bail!("{name} was stopped and started again meanwhile");
            }
            Ok(())
        };
        let still_up = || {
            same_vmm()?;
            self.still_running(name, &rebooting.console)
        };
        let deadline = crate::vms::Deadline::in_secs(rebooting.limit.as_secs());
        let done = match rebooting.asked {
            true => format!("rebooted {name}"),
            false => format!("hard-reset {name} (agent unreachable)"),
        };
        use crate::reboot::Back;
        let back = crate::reboot::wait(&rebooting.boot, &rebooting.guest, deadline, still_up).await;
        // Another VMM may have replaced this one since the wait last checked: its socket looks like
        // a restart.
        match back.and_then(|back| same_vmm().map(|()| back)) {
            Ok(Back::Answered) => Reply::ok(done),
            Ok(Back::Restarted) => Reply::ok(format!("{done}; its guest may still be booting")),
            Ok(Back::Ended) => Reply::ok(format!("{done}; its guest then powered off")),
            Err(e) => Reply::err(format!("rebooting {name}: {e:#}")),
        }
    }

    /// Block new starts and cancel pending builds. [`Self::finish_starts`] waits for them.
    /// Power off guests concurrently within `shutdown::STOP_GRACE` (`bundle::service::STOP_GRACE`
    /// for bundles), then kill and reap remaining VMMs and helpers.
    pub fn stop_all(&self) {
        {
            let mut starts = self.starts_guard();
            self.ending.store(true, Ordering::SeqCst);
            if starts.running > 0 && starts.cancelled.is_none() {
                starts.cancelled = Some(crate::termclean::cancel_builds());
            }
        }
        let mut units = self.units_guard();
        // A start still waiting on its dependencies gives up.
        for st in units.values_mut() {
            st.stops += 1;
        }
        // Compute addresses while borrowing the map immutably. It is unchanged before `iter_mut`,
        // so both iterators have the same order and `zip` aligns.
        let addrs: Vec<_> = units.values().map(|st| unit_addr(&st.dir)).collect();
        let mut vmms: Vec<(&str, &SocketAddr, &mut Child)> = Vec::new();
        // Bundle units try the power button before their agent. Stop each on
        // a thread of its own, alongside the others.
        let mut windows: Vec<(&str, &Path, &mut Child)> = Vec::new();
        for ((name, st), addr) in units.iter_mut().zip(&addrs) {
            let Some(child) = st.child.as_mut() else {
                continue;
            };
            // As in `stop`, only the agent needs the guest thawed first.
            if let crate::compose::Source::Bundle { .. } = st.unit.source {
                windows.push((name.as_str(), st.dir.as_path(), child));
            } else {
                crate::vmmctl::thaw(&crate::vmm::vm_control_socket(&st.dir));
                vmms.push((name.as_str(), addr, child));
            }
        }
        std::thread::scope(|scope| {
            for (name, dir, child) in windows {
                scope.spawn(move || {
                    if !crate::bundle::service::stop(name, child, dir) {
                        eprintln!("virtkit: {name}: ended (the guest did not power off)");
                    }
                });
            }
            // Report each forced end and its reason immediately.
            crate::shutdown::power_off_then_kill(&mut vmms);
        });
        for st in units.values_mut() {
            st.child = None; // killed and reaped above
            for mut a in st.aux.drain(..) {
                let _ = a.kill();
                let _ = a.wait();
            }
            st.guard = None;
            st.firmware = None;
            st.locks.clear();
            st.entries = None;
        }
    }

    /// After [`Self::stop_all`], wait up to [`STARTS_GRACE`] for pending starts unless
    /// `shutdown::end_now` cuts the wait short. End any remaining build VMs and release
    /// cancellation so later builds can run. The start threads do not delay process exit.
    pub fn finish_starts(&self) {
        let deadline = std::time::Instant::now() + STARTS_GRACE;
        let mut starts = self.starts_guard();
        while starts.running > 0 {
            if std::time::Instant::now() >= deadline || crate::shutdown::ending_now() {
                starts.cancelled = None;
                drop(starts);
                crate::shutdown::end_child_vms();
                return;
            }
            // Poll frequently because `ending_now` does not wake this wait.
            let step = std::time::Duration::from_millis(50);
            starts = self
                .start_ended
                .wait_timeout(starts, step)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn logs(&self, name: &str, lines: usize) -> Reply {
        let u = self.units_guard();
        let Some(st) = u.get(name) else {
            return Reply::err(format!("no such unit {name:?}"));
        };
        let console = st.dir.join(crate::run::CONSOLE_LOG);
        match console_tail(&console, MAX_LOGS_TAIL) {
            Ok(text) => {
                let mut tail: Vec<&str> = text.lines().rev().take(lines).collect();
                tail.reverse();
                Reply::ok(tail.join("\n"))
            }
            Err(e) => Reply::err(format!("reading {}: {e}", console.display())),
        }
    }
}

/// Control connections a guest may hold open at once. The host's own clients (`vk list`,
/// `vk dev`) dial [`host_control_socket`] instead, so a guest at this bound locks out only
/// itself.
const MAX_CONTROL_CONNECTIONS: usize = 16;

/// How long a control connection may sit between requests before the manager drops it. A
/// request in progress (a `Start` building on demand) is not idle; the guest's client
/// reconnects on its next request.
const CONTROL_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// The most of a unit's console `logs` reads: the end of it, which is where its last lines
/// are. The console grows without bound and the guest writes it, so reading it whole would
/// let a guest asking for its own logs make the host hold all of it.
///
/// An eighth of a control message: lossy decoding turns each invalid byte into three and JSON
/// escapes a control character into six, so the reply carrying the tail still fits.
const MAX_LOGS_TAIL: u64 = vk_core::fleetctl::MAX_MSG / 8;

/// The whole lines in the last `max` bytes of `path`, as text — lossy, since the guest writes
/// it. A line the cut lands inside is dropped rather than shown from its middle.
fn console_tail(path: &Path, max: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len <= max {
        // Still bounded: the guest may be writing past `len` meanwhile.
        let mut bytes = Vec::new();
        f.take(max).read_to_end(&mut bytes)?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    // From one byte before the cut, so a cut right after a newline keeps the line it starts.
    f.seek(SeekFrom::Start(len - max - 1))?;
    let mut bytes = Vec::new();
    f.take(max + 1).read_to_end(&mut bytes)?;
    let whole = bytes
        .iter()
        .position(|&b| b == b'\n')
        .map_or(&[][..], |nl| &bytes[nl + 1..]);
    Ok(String::from_utf8_lossy(whole).into_owned())
}

/// Sleep for `duration`, giving up once `cancelled`.
fn pause(duration: std::time::Duration, cancelled: &dyn Fn() -> bool) -> Result<()> {
    let until = std::time::Instant::now() + duration;
    loop {
        if cancelled() {
            anyhow::bail!("stopped while waiting for its dependencies");
        }
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        std::thread::sleep(left.min(std::time::Duration::from_millis(250)));
    }
}

/// The exit code a Linux guest's agent logged for its service in `console` (the last one: a
/// service is started once per boot), if any.
fn service_exit_code(console: &Path) -> Option<i32> {
    const MARK: &str = "vk-agent init: service exited (code ";
    let text = std::fs::read_to_string(console).ok()?;
    let line = text.lines().rev().find(|l| l.contains(MARK))?;
    let rest = &line[line.find(MARK)? + MARK.len()..];
    rest[..rest.find(')')?].parse().ok()
}

/// Build a unit's agent exec address from its runtime directory.
fn unit_addr(dir: &Path) -> SocketAddr {
    crate::vmm::exec_addr(
        &dir.join(crate::units::VSOCK_SOCKET),
        crate::units::VSOCK_PORT,
    )
}

/// A unit asked to reboot, for [`Manager::wait_rebooted`].
struct Rebooting {
    /// Its agent accepted the request. Otherwise its VMM was told to reset it.
    asked: bool,
    /// PID of the VMM. A reboot does not change it.
    pid: u32,
    console: PathBuf,
    boot: crate::reboot::Boot,
    guest: crate::reboot::Guest,
    /// How long the guest has to shut down and boot again.
    limit: std::time::Duration,
}

/// Reap an exited VMM before reporting its state and PID in `list` and `status` replies.
fn unit_status(name: &str, st: &mut UnitState) -> UnitStatus {
    let state = state_of(st);
    UnitStatus {
        name: name.into(),
        state: state.into(),
        ip: st.svc.ip.clone(),
        pid: st.child.as_ref().map(Child::id),
        mem: st.mem(),
        image: Some(match &st.unit.source {
            crate::compose::Source::Image(reference) => reference.clone(),
            _ => name.into(),
        }),
    }
}

/// "running" if the unit's child is alive, else "stopped". Reaps a child that has
/// exited (e.g. the service crashed) so the reported state reflects reality; a child
/// whose status can't be read is conservatively reported "running" (and left for a
/// later poll to reap).
fn state_of(st: &mut UnitState) -> &'static str {
    match st.child.as_mut().map(Child::try_wait) {
        Some(Ok(None)) | Some(Err(_)) => "running",
        Some(Ok(Some(status))) => {
            st.child = None;
            st.exited = Some(status);
            st.firmware = None;
            // Release the disks for a restart or another run of the persistent bundle.
            st.locks.clear();
            st.entries = None;
            "stopped"
        }
        None => "stopped",
    }
}

/// The host-only control socket of a run whose guest-facing one is the per-port socket of
/// base `vsock`. The VMM forwards guest connections to `<vsock>_<CONTROL_PORT>` only, so a guest
/// cannot reach this one, nor fill its connections.
pub fn host_control_socket(vsock: &Path) -> PathBuf {
    let mut socket =
        vk_core::net::hybrid_socket(vsock, vk_core::fleetctl::CONTROL_PORT).into_os_string();
    socket.push(".host");
    socket.into()
}

/// Serve the control protocol (a session of request/reply pairs per connection — the guest's
/// /run/vk/services bridge keeps one connection open across operations) on both of a VM's
/// control sockets: the guest's, the per-port socket of base `vsock`, holding at most
/// [`MAX_CONTROL_CONNECTIONS`]; and the host's own, [`host_control_socket`].
pub async fn control_server(vsock: &Path, mgr: Arc<Manager>) -> Result<()> {
    let guest = bind_control(&vk_core::net::hybrid_socket(
        vsock,
        vk_core::fleetctl::CONTROL_PORT,
    ))?;
    let host = bind_control(&host_control_socket(vsock))?;
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNECTIONS));
    tokio::try_join!(
        serve_control(guest, Some(slots), mgr.clone()),
        serve_control(host, None, mgr),
    )?;
    Ok(())
}

/// A services-only run needs only the host control socket. Bind it before returning the
/// server so a bind failure prevents registration of unreachable services.
pub fn host_control_server(
    vsock: &Path,
    mgr: Arc<Manager>,
) -> Result<impl std::future::Future<Output = Result<()>> + use<>> {
    let host = bind_control(&host_control_socket(vsock))?;
    Ok(serve_control(host, None, mgr))
}

fn bind_control(listen: &Path) -> Result<tokio::net::UnixListener> {
    let _ = std::fs::remove_file(listen);
    vk_core::unixpath::bind_tokio(listen)
        .with_context(|| format!("control: bind {}", listen.display()))
}

/// Accept on `listener`, holding a slot per connection when `slots` is given.
/// When all slots are held, wait for a connection to close before accepting another.
async fn serve_control(
    listener: tokio::net::UnixListener,
    slots: Option<Arc<tokio::sync::Semaphore>>,
    mgr: Arc<Manager>,
) -> Result<()> {
    loop {
        let slot = match &slots {
            Some(slots) => Some(slots.clone().acquire_owned().await?),
            None => None,
        };
        let (conn, _) = listener.accept().await?;
        let mgr = mgr.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(e) = handle_control(conn, mgr).await {
                eprintln!("virtkit: control request: {e:#}");
            }
        });
    }
}

/// Run `task` on a dedicated thread and return its result. `spawn_blocking` would delay
/// runtime and process shutdown if the task outlived the run.
pub fn on_thread<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = Result<T>> + Unpin {
    let (done, outcome) = tokio::sync::oneshot::channel();
    let thread = std::thread::Builder::new().spawn(move || {
        let _ = done.send(task());
    });
    Box::pin(async move {
        thread.context("starting a thread")?;
        outcome.await.context("its thread panicked")
    })
}

async fn handle_control(conn: tokio::net::UnixStream, mgr: Arc<Manager>) -> Result<()> {
    let (rd, mut wr) = conn.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    loop {
        // The peer hanging up or idling between requests is the normal end of a session. A
        // request is a unit name and an operation: bounded to that, not to a reply's size.
        let read = vk_core::fleetctl::read_msg_capped::<_, Request>(
            &mut rd,
            vk_core::fleetctl::MAX_REQUEST,
        );
        let Ok(Ok(req)) = tokio::time::timeout(CONTROL_IDLE, read).await else {
            return Ok(());
        };
        match req {
            // Start/Restart may build the image on demand — a long, blocking op whose
            // progress streams back as Progress frames, then a terminal Done.
            Request::Start { unit } => stream_start(&mut wr, &mgr, unit, false, false).await?,
            Request::StartCached { unit } => stream_start(&mut wr, &mgr, unit, false, true).await?,
            Request::Restart { unit } => stream_start(&mut wr, &mgr, unit, true, false).await?,
            Request::Reboot { unit } => {
                let reply = reboot_and_wait(&mgr, unit).await;
                vk_core::fleetctl::write_msg(&mut wr, &Frame::Done(reply)).await?;
            }
            // Stop holds the units lock while the guest powers off. Run every other request
            // outside the runtime too, so a status waiting on that lock does not occupy a
            // runtime worker for the grace period.
            other => {
                let mgr = Arc::clone(&mgr);
                let reply = tokio::task::spawn_blocking(move || mgr.handle(other))
                    .await
                    .unwrap_or_else(|e| Reply::err(format!("request task failed: {e}")));
                vk_core::fleetctl::write_msg(&mut wr, &Frame::Done(reply)).await?;
            }
        }
    }
}

/// Reboot `unit`, then wait for its guest. The request runs on a thread of its own
/// ([`on_thread`]), as it blocks on the units lock and on the guest's agent.
async fn reboot_and_wait(mgr: &Arc<Manager>, unit: String) -> Reply {
    let asked = on_thread({
        let (mgr, unit) = (Arc::clone(mgr), unit.clone());
        move || mgr.reboot(&unit)
    });
    match asked.await {
        Ok(Ok(rebooting)) => mgr.wait_rebooted(&unit, &rebooting).await,
        Ok(Err(refused)) => refused,
        Err(e) => Reply::err(format!("rebooting {unit}: {e:#}")),
    }
}

/// Run a start or restart on a thread of its own ([`on_thread`]). Drain its unbounded progress
/// channel into `Progress` frames until it drops its sink. If the peer disconnects, the build
/// continues. Send a successful `Done` after the agent answers within the boot timeout.
async fn stream_start(
    wr: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    mgr: &Arc<Manager>,
    unit: String,
    restart: bool,
    cached: bool,
) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let sink: crate::build::ProgressSink = Arc::new(move |line: &str| {
        let _ = tx.send(line.to_string());
    });
    let task = on_thread({
        let (mgr, unit) = (Arc::clone(mgr), unit.clone());
        move || {
            if restart {
                let _ = mgr.stop(&unit);
            }
            let reply = mgr.start_streamed(&unit, Some(sink), cached);
            let dir = mgr.units_guard().get(&unit).map(|st| st.dir.clone());
            (reply, dir)
        }
    });
    // A disconnected peer drops the receiver. The build can still warm the store until the
    // run ends, but its result goes unobserved. Only draining progress through build and
    // boot lets us report a thread panic as a `Reply::err`.
    while let Some(line) = rx.recv().await {
        vk_core::fleetctl::write_msg(wr, &Frame::Progress(line)).await?;
    }
    let (mut reply, dir) = task
        .await
        .unwrap_or_else(|e| (Reply::err(format!("starting {unit}: {e:#}")), None));
    if reply.ok
        && let Some(dir) = dir
        && let Err(e) = mgr.wait_ready(&unit, &dir).await
    {
        reply = Reply::err(format!("{e:#}"));
    }
    vk_core::fleetctl::write_msg(wr, &Frame::Done(reply)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for one test, under a name no other run computes.
    fn scratch_dir(name: &str) -> PathBuf {
        let nonce = crate::scratch::random_nonce().unwrap();
        let dir = std::env::temp_dir().join(format!("vk-manager-{name}-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Only the end of a long console is read, and only its whole lines.
    #[test]
    fn a_console_is_read_from_its_end_in_whole_lines() {
        let dir = scratch_dir("console-tail");
        let path = dir.join("console.log");
        std::fs::write(&path, b"first line\nsecond\nthird\n").unwrap();
        assert_eq!(
            console_tail(&path, 1 << 20).unwrap(),
            "first line\nsecond\nthird\n"
        );
        // A cut inside "second" drops what is left of it.
        assert_eq!(console_tail(&path, 9).unwrap(), "third\n");
        // A cut right after a newline keeps the whole line it starts.
        assert_eq!(console_tail(&path, 13).unwrap(), "second\nthird\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The guest's and host's control clients of a test server on `vsock`, once it listens.
    async fn control_sockets(vsock: &Path) -> (PathBuf, PathBuf) {
        let guest = vk_core::net::hybrid_socket(vsock, vk_core::fleetctl::CONTROL_PORT);
        let host = host_control_socket(vsock);
        while !host.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        (guest, host)
    }

    // Only the manager of a `vk dev` primary's run lists endpoints, and from its state
    // directory alone.
    #[test]
    fn endpoints_are_listed_only_for_a_dev_primary() {
        let mut mgr = manager_over_two_units();
        let refused = mgr.handle(Request::Endpoints);
        assert!(!refused.ok);
        assert!(
            refused.message.contains("not the primary"),
            "{}",
            refused.message
        );
        assert!(refused.endpoints.is_none());

        let dir = scratch_dir("endpoints");
        mgr.dirs.dev_state = Some(dir.clone());
        let unrecorded = mgr.handle(Request::Endpoints);
        assert!(!unrecorded.ok, "no declarations recorded yet");
        crate::devendpoints::record_declared(&dir, &[]).unwrap();
        let listed = mgr.handle(Request::Endpoints);
        assert!(listed.ok, "{}", listed.message);
        assert_eq!(listed.endpoints, Some(serde_json::json!([])));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A list request over a fresh connection to `socket`, and its reply.
    async fn list_over(socket: &Path) -> Reply {
        let (rd, mut wr) = tokio::net::UnixStream::connect(socket)
            .await
            .unwrap()
            .into_split();
        let mut rd = tokio::io::BufReader::new(rd);
        vk_core::fleetctl::write_msg(&mut wr, &Request::List)
            .await
            .unwrap();
        let Frame::Done(reply) = vk_core::fleetctl::read_msg(&mut rd).await.unwrap() else {
            panic!("a list answers with Done");
        };
        reply
    }

    /// A guest holding every connection it may leaves the host's clients served on their own
    /// socket while its own next connection waits, until one of its connections closes. No
    /// connection here reaches the idle bound, so nothing frees a slot but the guest.
    #[tokio::test]
    async fn a_guest_at_its_connection_bound_leaves_the_host_served() {
        use tokio::net::UnixStream;
        let dir = scratch_dir("control");
        let vsock = dir.join("vsock.sock");
        let mgr = Arc::new(manager_over_two_units());
        tokio::spawn({
            let vsock = vsock.clone();
            async move { control_server(&vsock, mgr).await }
        });
        let (guest, host) = control_sockets(&vsock).await;
        let mut held = Vec::new();
        for _ in 0..MAX_CONTROL_CONNECTIONS {
            held.push(UnixStream::connect(&guest).await.unwrap());
        }

        // Not served in a while; a short wait, since a slow server only lets this pass.
        let mut over = std::pin::pin!(list_over(&guest));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut over)
                .await
                .is_err(),
            "a guest connection past the bound was served"
        );
        // Bounded well inside the idle bound, which would free the slots.
        let reply = tokio::time::timeout(CONTROL_IDLE / 2, list_over(&host))
            .await
            .expect("the host waited for a slot");
        assert!(reply.ok, "{}", reply.message);

        held.pop();
        assert!(over.await.ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A guest connection is dropped after [`CONTROL_IDLE`], not before. With the clock paused,
    /// the idle wait is the only timer, so advancing to it elapses the bound.
    #[tokio::test(start_paused = true)]
    async fn an_idle_guest_connection_is_dropped_at_the_idle_bound() {
        use tokio::io::AsyncReadExt;
        let dir = scratch_dir("control-idle");
        let vsock = dir.join("vsock.sock");
        let mgr = Arc::new(manager_over_two_units());
        tokio::spawn({
            let vsock = vsock.clone();
            async move { control_server(&vsock, mgr).await }
        });
        let (guest, _) = control_sockets(&vsock).await;
        let opened = tokio::time::Instant::now();
        let mut idle = tokio::net::UnixStream::connect(&guest).await.unwrap();
        assert_eq!(idle.read(&mut [0u8; 1]).await.unwrap(), 0);
        assert!(
            opened.elapsed() >= CONTROL_IDLE,
            "an idle connection closed early"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_linux_services_exit_code_is_the_last_one_its_agent_logged() {
        let dir = scratch_dir("exit-code");
        let console = dir.join("console.log");
        assert_eq!(service_exit_code(&console), None, "no console yet");
        std::fs::write(
            &console,
            "06:31:22 [INFO] vk-agent init: service pid 56\n\
             07:30:30 [INFO] vk-agent init: service exited (code 0)\n\
             boot again\n\
             07:31:02 [INFO] vk-agent init: service exited (code 1)\n",
        )
        .unwrap();
        assert_eq!(service_exit_code(&console), Some(1));
        std::fs::write(&console, "vk-agent init: service exited (code -15)\n").unwrap();
        assert_eq!(service_exit_code(&console), Some(-15));
        std::fs::write(&console, "a guest that never ran a service\n").unwrap();
        assert_eq!(service_exit_code(&console), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stopped_run_starts_nothing_more() {
        let mgr = manager_over_two_units();
        drop(mgr.starting().expect("a live run starts its units"));
        mgr.stop_all();
        let reply = mgr.start("cache");
        assert!(!reply.ok);
        assert!(reply.message.contains("is ending"), "{}", reply.message);
        mgr.finish_starts();
    }

    /// Run separately because build cancellation and VM shutdown are process-wide.
    #[test]
    fn a_stopped_run_cancels_its_starts_builds_and_leaves_one_that_does_not_end() {
        if crate::testutil::rerun_alone(
            "manager::tests::a_stopped_run_cancels_its_starts_builds_and_leaves_one_that_does_not_end",
        ) {
            return;
        }
        let build = || {
            let token = tokio_util::sync::CancellationToken::new();
            drop(crate::termclean::cancel_on_signal(&token));
            token
        };
        let mgr = manager_over_two_units();
        let starting = mgr.starting().unwrap();
        assert!(!build().is_cancelled());
        mgr.stop_all();
        assert!(
            build().is_cancelled(),
            "a build the start only now comes to"
        );
        crate::shutdown::end_now();
        mgr.finish_starts();
        assert!(!build().is_cancelled(), "a build after the run");
        drop(starting);
        mgr.finish_starts();
    }

    /// Simulate shutdown taking the units lock before a pending start.
    #[test]
    fn a_start_that_waited_out_the_runs_stop_does_not_boot() {
        let mgr = manager_over_two_units();
        let reply = std::thread::scope(|s| {
            let units = mgr.units_guard();
            let start = s.spawn(|| mgr.start("cache"));
            while mgr.starts_guard().running == 0 {
                std::thread::yield_now();
            }
            mgr.ending.store(true, Ordering::SeqCst);
            drop(units);
            start.join().unwrap()
        });
        assert!(reply.message.contains("is ending"), "{}", reply.message);
    }

    #[test]
    fn a_wait_on_a_dependency_never_started_fails_and_a_stop_ends_a_wait() {
        let mgr = manager_over_two_units();
        let never = || false;
        for err in [
            mgr.wait_healthy("cache", &never).unwrap_err(),
            mgr.wait_completed("cache", &never).unwrap_err(),
        ] {
            assert!(format!("{err:#}").contains("was not started"), "{err:#}");
        }
        let stops = |mgr: &Manager| mgr.units_guard()["cache"].stops;
        let before = stops(&mgr);
        assert!(mgr.stop("cache").ok);
        mgr.stop_all();
        assert_eq!(stops(&mgr), before + 2);
        // A pause waited out would take all of its minute.
        let started = std::time::Instant::now();
        let long = std::time::Duration::from_secs(60);
        let err = pause(long, &|| true).unwrap_err();
        assert!(
            format!("{err:#}").contains("stopped while waiting"),
            "{err:#}"
        );
        assert!(started.elapsed() < long, "the pause was waited out");
    }

    /// A manager over one `build:` unit and one `image:` unit, provisioned as `plan_services`
    /// would leave them: each addressed, neither built.
    fn manager_over_two_units() -> Manager {
        manager_over_two_units_within(std::time::Duration::from_secs(120))
    }

    /// [`manager_over_two_units`] with a control-plane start waiting up to `boot_timeout`.
    fn manager_over_two_units_within(boot_timeout: std::time::Duration) -> Manager {
        let compose = "services:\n  db:\n    build: ./db\n  cache:\n    image: redis:7\n";
        let units = crate::compose::parse(compose, Path::new("/proj"), &|_| None, None).unwrap();
        let gw: Ipv4Addr = "192.168.127.1".parse().unwrap();
        let provisioned: Vec<_> = units
            .iter()
            .enumerate()
            .map(|(slot, unit)| {
                let svc = crate::units::provisioned(
                    unit,
                    PathBuf::from(format!("/tier/predicted-{}/runner.ext4", unit.name)),
                    Default::default(),
                    crate::units::Siting {
                        gateway: gw,
                        prefix: 24,
                        slot: slot as u32,
                        extra_ips: Vec::new(),
                    },
                    None,
                )
                .unwrap();
                (svc, PathBuf::from("/run/svc"), unit.clone())
            })
            .collect();
        Manager::new(
            "/nonexistent".into(),
            1024,
            gw,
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
            ManagerDirs {
                cache: PathBuf::from("/cache"),
                run: Some(PathBuf::from("/run/vm")),
                dev_state: None,
            },
            std::time::Duration::from_secs(1800),
            boot_timeout,
            provisioned,
        )
    }

    /// A machine that powered itself off can start again, here or as a `vk run`.
    #[test]
    fn a_machine_that_ended_lets_go_of_its_disks() {
        // A child another test forks meanwhile would hold the lock on.
        if crate::testutil::rerun_alone("manager::tests::a_machine_that_ended_lets_go_of_its_disks")
        {
            return;
        }
        let t = crate::testutil::scratch("machine-locks");
        let disk = t.0.join("d");
        std::fs::write(&disk, b"").unwrap();
        let lock = || crate::run::lock_exclusive(&disk, |_| anyhow::anyhow!("in use"));
        let mgr = manager_over_two_units();
        let mut units = mgr.units_guard();
        let st = units.get_mut("cache").unwrap();
        st.locks = vec![lock().unwrap()];
        let mut vmm = std::process::Command::new("true").spawn().unwrap();
        vmm.wait().unwrap();
        st.child = Some(vmm);
        assert!(lock().is_err());
        assert_eq!(state_of(st), "stopped");
        lock().unwrap();
    }

    /// The panic hook is process-wide, so the test that swaps it takes its turn rather than
    /// swallowing another test's panic message. Guards `()`, so a poisoning carries nothing.
    static HOOK_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_poisoned_units_lock_is_recovered_not_fatal() {
        let _serial = HOOK_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mgr = manager_over_two_units();
        // Poison the lock by unwinding while holding its guard.
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {})); // keep the expected panic out of the test log
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = mgr.units.lock().unwrap();
            panic!("boom while holding the units lock");
        }));
        std::panic::set_hook(prev);
        assert!(r.is_err(), "the closure must panic to poison the lock");
        assert!(
            mgr.units.is_poisoned(),
            "the lock is poisoned after the panic"
        );
        // Recovered, not fatal: the manager keeps answering over the poisoned lock instead of
        // failing every later request until the run restarts — on both a read-only guard and a
        // mutating one — and the first recovery clears the poison so later requests take the
        // normal path.
        assert_eq!(mgr.declared(), 2);
        assert!(
            mgr.status("db").ok,
            "a mutating-guard request also recovers"
        );
        assert!(!mgr.units.is_poisoned(), "recovery clears the poison flag");
    }

    fn entry(name: &str, recipe: bool) -> crate::vms::ServiceEntry {
        crate::vms::ServiceEntry {
            name: name.to_string(),
            exec_addr: format!("vsock-auto:///run/{name}/vsock.sock:4444"),
            stale_recipe: recipe.then(|| crate::vms::StaleRecipe {
                dockerfiles: vec![PathBuf::from("/proj/db/Dockerfile")],
                contexts: vec![PathBuf::from("/proj/db")],
                build_contexts: Vec::new(),
                build_args: Vec::new(),
                target: None,
                root_ext4: PathBuf::from("/tier/predicted-db/runner.ext4"),
            }),
        }
    }

    #[test]
    fn refreshing_records_the_entry_an_eager_start_adopted() {
        // A run's eager starts happen before it files its registry entry, so the adoption in
        // `start_streamed` has nothing to correct and this is what carries it instead. Without
        // it the entry keeps the address provisioning predicted for the run's whole life, and
        // `vk list --stale` weighs an image the service never booted.
        let mgr = manager_over_two_units();
        // What an eager start does once its build reports where it landed.
        let adopted = PathBuf::from("/tier/built-db/runner.ext4");
        mgr.units.lock().unwrap().get_mut("db").unwrap().svc.ext4 = adopted.clone();

        let mut entries = vec![entry("db", true), entry("cache", false)];
        mgr.refresh_service_images(&mut entries);

        assert_eq!(
            entries[0].stale_recipe.as_ref().unwrap().root_ext4,
            adopted,
            "the recorded image must follow the entry the build settled on"
        );
        // An `image:` service carries no recipe, and an unknown name must not panic.
        assert!(entries[1].stale_recipe.is_none());
        mgr.refresh_service_images(&mut [entry("absent", true)]);
    }

    /// A start leaves the sidecars of the images it boots from to the references provisioning
    /// holds: no link planted there is written through.
    #[test]
    fn a_start_follows_no_link_beside_its_images() {
        let state = crate::testtmp::Scratch::dir("vk-start-linked");
        let mut mgr = manager_over_two_units();
        mgr.dirs.cache = state.to_path_buf();
        let victim = state.join("victim");
        std::fs::write(&victim, "theirs").unwrap();
        let [ext4, kernel] = ["root", "kernel"].map(|name| {
            let base = state.join("docker").join(name);
            std::fs::create_dir_all(&base).unwrap();
            std::os::unix::fs::symlink(&victim, base.join(".used")).unwrap();
            base.join("runner.ext4")
        });
        {
            let mut units = mgr.units_guard();
            let st = units.get_mut("cache").unwrap();
            st.svc.ext4 = ext4;
            st.svc.kernel_image = Some(kernel);
            st.dir = state.join("unit");
        }
        // There is nothing to boot.
        assert!(!mgr.start("cache").ok);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "theirs");
    }

    #[tokio::test]
    async fn waiting_on_a_unit_that_is_not_running_fails_at_once() {
        let mgr = manager_over_two_units();
        let dir = mgr.units_guard()["cache"].dir.clone();
        let err = mgr.wait_ready("cache", &dir).await.unwrap_err().to_string();
        assert!(
            err.contains("cache stopped before its agent answered"),
            "{err}"
        );
        let err = mgr
            .wait_ready("absent", &dir)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no such unit"), "{err}");
    }

    #[test]
    fn a_unit_reports_its_vmm_memory_and_image_for_vk_list() {
        let mgr = manager_over_two_units();
        let line = crate::testchild::Lifeline::new();
        let child = line
            .join(std::process::Command::new("sleep").arg("600"))
            .spawn()
            .unwrap();
        let pid = child.id();
        mgr.units_guard().get_mut("cache").unwrap().child = Some(child);
        let list = mgr.list();
        let by = |n: &str| list.units.iter().find(|u| u.name == n).unwrap().clone();
        let cache = by("cache");
        assert_eq!((cache.state.as_str(), cache.pid), ("running", Some(pid)));
        assert_eq!(cache.mem.as_deref(), Some(crate::units::DEFAULT_MEM));
        assert_eq!(
            cache.image.as_deref(),
            Some("redis:7"),
            "an image: unit names its image"
        );
        let db = by("db");
        assert_eq!((db.state.as_str(), db.pid), ("stopped", None));
        assert_eq!(
            db.image.as_deref(),
            Some("db"),
            "a build: unit goes by its service name"
        );
        mgr.stop_all();
    }

    #[test]
    fn a_bundle_unit_reports_the_memory_it_boots_with() {
        let t = crate::testutil::scratch("bundle-mem");
        let mgr = manager_over_two_units();
        {
            let mut units = mgr.units_guard();
            let st = units.get_mut("cache").unwrap();
            st.unit.source = crate::compose::Source::Bundle {
                dir: t.0.clone(),
                command: None,
                snapshot: false,
                machine: false,
            };
            st.svc.ext4 = t.0.clone();
        }
        let mem = || {
            let list = mgr.list();
            let unit = list.units.iter().find(|u| u.name == "cache").unwrap();
            unit.mem.clone()
        };
        let manifest = t.0.join(crate::uefi::MANIFEST);
        assert_eq!(
            mem(),
            None,
            "a bundle that cannot be read has no known size"
        );
        std::fs::write(&manifest, r#"{"firmware":"uefi","disks":["d"]}"#).unwrap();
        assert_eq!(mem().as_deref(), Some("4G"));
        std::fs::write(&manifest, r#"{"firmware":"uefi","disks":["d"],"mem":"6G"}"#).unwrap();
        assert_eq!(mem().as_deref(), Some("6G"));

        let line = crate::testchild::Lifeline::new();
        let child = line
            .join(std::process::Command::new("sleep").arg("600"))
            .spawn()
            .unwrap();
        mgr.units_guard()
            .get_mut("cache")
            .unwrap()
            .booted_bundle(crate::bundle::service::Booted {
                child,
                firmware: None,
                locks: Vec::new(),
                entries: Default::default(),
                mem: "5G".into(),
                health: crate::health::Target::GuestAgent(PathBuf::new()),
            });
        assert_eq!(
            mem().as_deref(),
            Some("5G"),
            "a running guest keeps the size it booted with"
        );

        {
            let mut units = mgr.units_guard();
            let st = units.get_mut("cache").unwrap();
            let mut child = st.child.take().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert_eq!(mem().as_deref(), Some("6G"), "its next boot's once stopped");
        mgr.units_guard().get_mut("cache").unwrap().svc.mem = Some("8G".into());
        assert_eq!(mem().as_deref(), Some("8G"));
    }

    /// Point `cache` at a VMM stand-in that exits with `code` right away, as a guest that
    /// powers off does; `wait_ready` keeps probing until it has.
    fn exiting_unit(mgr: &Manager, code: i32) -> PathBuf {
        let child = std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .spawn()
            .unwrap();
        let mut u = mgr.units_guard();
        let st = u.get_mut("cache").unwrap();
        st.child = Some(child);
        st.dir.clone()
    }

    #[tokio::test]
    async fn a_unit_whose_guest_powered_off_cleanly_is_ready() {
        // A one-shot service (`command: cp …`) powers its guest off as soon as it finishes,
        // possibly before a probe reaches its agent: the start succeeded.
        let mgr = manager_over_two_units();
        let dir = exiting_unit(&mgr, 0);
        mgr.wait_ready("cache", &dir).await.unwrap();
    }

    #[tokio::test]
    async fn a_unit_whose_vmm_failed_before_its_agent_answered_is_an_error() {
        let mgr = manager_over_two_units();
        let dir = exiting_unit(&mgr, 1);
        let err = mgr.wait_ready("cache", &dir).await.unwrap_err().to_string();
        assert!(
            err.contains("cache stopped before its agent answered"),
            "{err}"
        );
    }

    /// Provisioning drives only its own boot's guest, never a stopped or replacement guest.
    #[test]
    fn a_provisioning_drives_only_the_boot_it_is_for() {
        let mgr = manager_over_two_units();
        let set = |child: Option<std::process::Child>, boots: u64| {
            let mut u = mgr.units_guard();
            let st = u.get_mut("cache").unwrap();
            if let Some(mut old) = std::mem::replace(&mut st.child, child) {
                let _ = old.kill();
                let _ = old.wait();
            }
            st.boots = boots;
        };
        // The manager owns the child handles, so the test guards their group separately.
        let line = crate::testchild::Lifeline::new();
        let sleeper = || {
            line.join(std::process::Command::new("sleep").arg("600"))
                .spawn()
                .unwrap()
        };
        set(Some(sleeper()), 1);
        assert!(mgr.boot_running("cache", 1));
        // Stopped: its guest is gone.
        set(None, 1);
        assert!(!mgr.boot_running("cache", 1));
        // Started again: the guest up is the next boot's.
        set(Some(sleeper()), 2);
        assert!(!mgr.boot_running("cache", 1));
        assert!(mgr.boot_running("cache", 2));
        set(None, 2);
    }

    #[tokio::test]
    async fn a_unit_whose_agent_never_answers_times_out_and_is_left_running() {
        let mgr = manager_over_two_units_within(std::time::Duration::ZERO);
        // A live child stands in for the VMM; the unit's dir holds no exec socket.
        let line = crate::testchild::Lifeline::new();
        let dir = {
            let mut u = mgr.units_guard();
            let st = u.get_mut("cache").unwrap();
            st.child = Some(
                line.join(std::process::Command::new("sleep").arg("600"))
                    .spawn()
                    .unwrap(),
            );
            st.dir.clone()
        };
        let err = mgr.wait_ready("cache", &dir).await.unwrap_err().to_string();
        let mut child = mgr
            .units_guard()
            .get_mut("cache")
            .unwrap()
            .child
            .take()
            .unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(err.contains("cache not ready after 0s"), "{err}");
        assert!(err.contains("still running"), "{err}");
    }

    #[tokio::test]
    async fn a_rebooted_unit_is_waited_for_until_it_is_back_or_replaced() {
        let t = crate::testutil::scratch("mgr-rebooted");
        let mgr = manager_over_two_units();
        let line = crate::testchild::Lifeline::new();
        let vmm = line
            .join(std::process::Command::new("sleep").arg("600"))
            .spawn()
            .unwrap();
        let pid = vmm.id();
        mgr.units_guard().get_mut("cache").unwrap().child = Some(vmm);
        let control = t.0.join("vmm.sock");
        let rebooting = |pid, asked| Rebooting {
            asked,
            pid,
            console: t.0.join("console.log"),
            boot: crate::reboot::Boot::current(&control),
            guest: crate::reboot::Guest::Silent,
            limit: std::time::Duration::from_secs(60),
        };
        // Kept until the end: a bound socket keeps its inode number from being used again.
        let mut binds = Vec::new();
        let mut restart = || {
            let _ = std::fs::remove_file(&control);
            binds.push(std::os::unix::net::UnixListener::bind(&control).unwrap());
        };
        // Another VMM has replaced the one asked to reboot, before or after binding its socket.
        for bound in [false, true] {
            let rebooting = rebooting(pid + 1, true);
            if bound {
                restart();
            }
            let replaced = mgr.wait_rebooted("cache", &rebooting).await;
            assert!(!replaced.ok);
            assert!(
                replaced.message.contains("stopped and started again"),
                "{}",
                replaced.message
            );
        }
        for (asked, says) in [(true, "rebooted cache"), (false, "hard-reset cache")] {
            let rebooting = rebooting(pid, asked);
            restart();
            let back = mgr.wait_rebooted("cache", &rebooting).await;
            assert!(back.ok, "{}", back.message);
            assert!(back.message.starts_with(says), "{}", back.message);
        }
        // Once the VMM is killed, the wait fails, whether the VM had restarted or not.
        let before = rebooting(pid, true);
        let after = Rebooting {
            guest: crate::reboot::Guest::VkAgent(SocketAddr::Unix(t.0.join("absent.sock"))),
            ..rebooting(pid, true)
        };
        (mgr.units_guard().get_mut("cache").unwrap().child.as_mut())
            .unwrap()
            .kill()
            .unwrap();
        let ended = mgr.wait_rebooted("cache", &before).await;
        assert!(!ended.ok, "{}", ended.message);
        restart();
        let ended = mgr.wait_rebooted("cache", &after).await;
        assert!(!ended.ok, "{}", ended.message);
    }

    #[tokio::test]
    async fn a_unit_whose_agent_answers_is_ready() {
        let mgr = manager_over_two_units();
        // A live child stands in for the VMM; an exec server bound late stands in for the
        // agent, at the per-port socket the unit's `vsock-auto` address resolves to first.
        let dir = std::env::temp_dir().join(format!("vk-mgr-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let SocketAddr::VsockAuto { path, port } = unit_addr(&dir) else {
            panic!("a unit's exec address is vsock-auto");
        };
        let agent = SocketAddr::Unix(vk_core::net::hybrid_socket(&path, port));
        let line = crate::testchild::Lifeline::new();
        mgr.units_guard().get_mut("cache").unwrap().child = Some(
            line.join(std::process::Command::new("sleep").arg("600"))
                .spawn()
                .unwrap(),
        );
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            vk_core::exec::server::run_server(
                &agent,
                Some(std::time::Duration::from_secs(60)),
                None,
                vec![],
                vec![],
                vk_core::exec::server::Limits::default(),
            )
            .await
            .unwrap();
        });
        let res = mgr.wait_ready("cache", &dir).await;
        let mut child = mgr
            .units_guard()
            .get_mut("cache")
            .unwrap()
            .child
            .take()
            .unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        res.unwrap();
    }
}
