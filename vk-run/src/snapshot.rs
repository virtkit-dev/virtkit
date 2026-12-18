//! `vk snapshot`: a running bundle VM, UEFI or BIOS (or every Windows service of a compose run) saved as a
//! bundle a later `vk run` starts from instead of booting.
//!
//! A snapshot bundle is a [`crate::uefi`] bundle whose `vm.json` carries `"snapshot"`: beside its
//! disks it holds the VM's `state.json` and the memory image it names, written by libkrun
//! through the VM's control socket ([`crate::vmmctl`]). Taking one ends the VM: its disk
//! overlays are linked into the bundle before the snapshot, so its last flush lands in them
//! too, then unlinked from the run once it has ended, so nothing writes them again. A run from
//! it gives the guest a new VM generation ID and keeps the snapshot's system UUID
//! ([`crate::uefi::guest_spec`]).
//!
//! The overlays keep their backing files' paths: a snapshot needs the bundle its VM ran (and
//! any snapshot that one was taken from) to stay where it is, unchanged.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::capture::PENDING;

/// How long a VM has to end after its snapshot's quit request.
const END_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 60 });

/// What a snapshot bundle's `vm.json` says beside its disks.
pub struct Machine {
    pub cpus: Option<u32>,
    pub mem: Option<String>,
    /// The VM's address on its run's network; None: it had none.
    pub addr: Option<Ipv4Addr>,
}

/// Snapshot the VM behind the control socket `control`, whose run directory holds its disk
/// overlays, into the new bundle `out`, and end it; `ended` says when it has. A failure before the
/// VM is asked to end resumes it and removes `out`, unless that has the last link to a disk; a
/// later one keeps `out`. `if_paused` tells the user what to do should the VM stay paused.
pub fn snapshot_vm(
    control: &Path,
    out: &Path,
    machine: impl FnOnce(&Path) -> Result<Machine>,
    ended: impl Fn() -> bool,
    if_paused: &str,
) -> Result<()> {
    let work = control.parent().context("the VM's run directory")?;
    if crate::diskagent::addr_if_any(work).is_some() {
        bail!(
            "the VM runs Linux with vk-agent, whose memory cannot be saved: `--offline` stops it \
             and saves its disks"
        );
    }
    let disks: Vec<PathBuf> = (0..)
        .map(|i| work.join(format!("disk{i}.qcow2")))
        .take_while(|p| p.exists())
        .collect();
    if disks.is_empty() {
        if work.join(crate::uefi::PERSISTENT).exists() {
            bail!(
                "the VM writes its persistent bundle's own disks, which a snapshot would depend \
                 on: it cannot be snapshotted"
            );
        }
        bail!("the VM's disks are not in {}", work.display());
    }
    // Check before calling `save`. On failure, `save` tries to resume even a VM the user paused.
    crate::vmmctl::can_snapshot(control)?;
    let vars = Some(work.join(crate::uefi::UEFI_VARS)).filter(|p| p.is_file());
    let _lock = lock(work)?;
    create_private_dir(out)?;
    let vars = vars.as_deref();
    let saved = save(control, &disks, vars, out, machine, if_paused);
    let ending = saved.is_ok();
    let taken = saved.and_then(|()| take_disks(work, &disks, vars, out, ended));
    taken.map_err(|e| {
        // Asked to end, the VM does so however late, and its run may then remove its directory.
        if ending || crate::capture::has_last_link(&disks, out) {
            return anyhow::anyhow!("{e:#}; {}", crate::capture::kept(work, out));
        }
        let _ = std::fs::remove_dir_all(out);
        e
    })
}

/// Save the VM into `out`, its manifest under the name [`PENDING`], and ask it to end; on failure
/// resume it.
fn save(
    control: &Path,
    disks: &[PathBuf],
    vars: Option<&Path>,
    out: &Path,
    machine: impl FnOnce(&Path) -> Result<Machine>,
    if_paused: &str,
) -> Result<()> {
    let pending = out.join(PENDING);
    let prepare = || -> Result<()> {
        let out = std::fs::canonicalize(out)?;
        let names = link_disks(disks, &out)?;
        // Keep the UEFI variable store with the disks: the snapshot's memory holds what the
        // guest read from it. A TPM's state is in the snapshot's own state.
        if let Some(vars) = vars {
            std::fs::hard_link(vars, out.join(crate::uefi::UEFI_VARS))
                .with_context(|| format!("linking {} into the snapshot", vars.display()))?;
        }
        // The guest restored from it keeps its system UUID ([`crate::uefi::guest_spec`]).
        let uuid = control.with_file_name(crate::uefi::SYSTEM_UUID);
        std::fs::copy(&uuid, out.join(crate::uefi::SYSTEM_UUID))
            .with_context(|| format!("copying {} into the snapshot", uuid.display()))?;
        crate::vmmctl::snapshot(control, &out)?;
        let machine = machine(&out)?;
        // A tap guest restores only on the tap it was taken on, with its MAC and address.
        let work = control.parent().context("the VM's run directory")?;
        let tap = crate::uefi::recorded_tap(work)?;
        // Restore requires the same firmware and TPM configuration as the snapshot.
        let state = snapshot_state(&out)?;
        let tpm = !state["legacy"]["tpm"].is_null();
        let bios = state["bios"] == true;
        let firmware = if bios { "bios" } else { "uefi" };
        // Exclude stray UEFI variables from BIOS snapshots.
        let vars = vars.filter(|_| !bios);
        if bios {
            crate::uefi::remove_files(&out, [crate::uefi::UEFI_VARS])?;
        }
        let balloon = has_device(&out, VIRTIO_ID_BALLOON)?;
        let reclaim = balloon
            .then(|| std::fs::read_to_string(work.join(crate::uefi::RECLAIM_POLICY)))
            .transpose()
            .context("reading the running guest's reclaim policy")?;
        let manifest = serde_json::json!({
            "firmware": firmware,
            "cpus": machine.cpus,
            "mem": machine.mem,
            "disks": names,
            "uefi_vars": vars.map(|_| crate::uefi::UEFI_VARS),
            "tpm": tpm,
            "balloon": balloon,
            "reclaim": reclaim,
            "snapshot": crate::uefi::SnapshotInfo {
                addr: machine.addr,
                tap,
                balloon_sizing: balloon && work.join(crate::uefi::BALLOON_SIZING).exists(),
            },
        });
        std::fs::write(&pending, serde_json::to_string_pretty(&manifest)?)
            .with_context(|| format!("writing {}", pending.display()))?;
        crate::vmmctl::quit(control)
    };
    prepare().map_err(|e| match crate::vmmctl::request(control, "resume") {
        Ok(()) => e,
        // The VM has ended.
        Err(_) if !crate::vms::vm_answers(control) => e,
        Err(re) => anyhow::anyhow!(
            "{e:#}; resuming the VM failed too ({re:#}), so it is left paused: {if_paused}"
        ),
    })
}

/// Once the VM has ended, unlink its disks from its run directory `work` and make `out`, which has
/// links to them, a bundle.
fn take_disks(
    work: &Path,
    disks: &[PathBuf],
    vars: Option<&Path>,
    out: &Path,
    ended: impl Fn() -> bool,
) -> Result<()> {
    let deadline = Instant::now() + END_TIMEOUT;
    while !ended() {
        if Instant::now() > deadline {
            bail!(
                "the VM did not end within {}s of its snapshot",
                END_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // The run may have removed its directory as it ended.
    let files = disks.iter().map(PathBuf::as_path).chain(vars);
    crate::uefi::remove_files(work, files).context("unlinking the disks from the run")?;
    // The TPM moved into the snapshot; the run's next machine starts with a new one.
    crate::uefi::remove_files(work, [crate::uefi::TPM_STATE])?;
    // Last: a bundle with its `vm.json` is whole.
    let manifest = out.join(crate::uefi::MANIFEST);
    std::fs::rename(out.join(PENDING), &manifest)
        .with_context(|| format!("writing {}", manifest.display()))
}

/// Keep other snapshots of the VM run in `work` out, while the returned file is held.
pub fn lock(work: &Path) -> Result<std::fs::File> {
    crate::run::lock_beside(&work.join(".virtkit-snapshot"), |_| {
        anyhow::anyhow!("another snapshot of this VM is being taken")
    })
}

/// Link the overlays `disks` of a running VM into `out`; return their names there. Called before
/// the VM is touched, as it fails if `out` is on another filesystem.
pub fn link_disks(disks: &[PathBuf], out: &Path) -> Result<Vec<String>> {
    let link = |(i, disk): (usize, &PathBuf)| {
        let name = format!("disk{i}.qcow2");
        std::fs::hard_link(disk, out.join(&name)).with_context(|| {
            format!(
                "linking {} into the snapshot (it must be on the run's filesystem)",
                disk.display()
            )
        })?;
        Ok(name)
    };
    disks.iter().enumerate().map(link).collect()
}

/// Create the new directory `dir`, and its missing parents, readable by its owner only: a
/// snapshot holds the guest's RAM or disks. An existing `dir` is refused.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))
}

/// The virtio device IDs of an entropy source and of a balloon (virtio 1.2 § 5).
const VIRTIO_ID_RNG: u64 = 4;
const VIRTIO_ID_BALLOON: u64 = 5;

/// Whether the VM `snapshot` was taken of had a virtio-rng, which its restore must then have,
/// and only then: libkrun restores the virtio-pci functions in order.
pub fn has_rng(snapshot: &Path) -> Result<bool> {
    has_device(snapshot, VIRTIO_ID_RNG)
}

/// Whether the VM `snapshot` was taken of had a virtio device of type `id`.
fn has_device(snapshot: &Path, id: u64) -> Result<bool> {
    let state = snapshot_state(snapshot)?;
    let pci = state["pci"]
        .as_array()
        .context("the snapshot's state.json has no `pci` list")?;
    Ok(pci
        .iter()
        .any(|function| function["device_type"].as_u64() == Some(id)))
}

/// The `state.json` libkrun wrote in `snapshot`.
fn snapshot_state(snapshot: &Path) -> Result<serde_json::Value> {
    let path = snapshot.join("state.json");
    serde_json::from_reader(std::io::BufReader::new(
        std::fs::File::open(&path).with_context(|| format!("reading {}", path.display()))?,
    ))
    .with_context(|| format!("parsing {}", path.display()))
}

/// Read a compose service's vCPU count and RAM (the sum of its RAM regions) from `snapshot`,
/// and its address from runtime dir `dir` ([`crate::bundle::service::ADDRESS`]).
fn service_machine(snapshot: &Path, dir: &Path) -> Result<Machine> {
    let state = snapshot_state(snapshot)?;
    let cpus = state["cpu"]["vcpus"].as_array().map(|v| v.len() as u32);
    let bytes: u64 = state["memory"]
        .as_array()
        .context("the snapshot records no memory")?
        .iter()
        .filter_map(|region| region["len"].as_u64())
        .sum();
    let path = dir.join(crate::bundle::service::ADDRESS);
    let addr = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .parse()
        .with_context(|| format!("parsing {}", path.display()))?;
    Ok(Machine {
        cpus,
        mem: Some(format!("{}M", bytes >> 20)),
        addr: Some(addr),
    })
}

/// Compose services, each its name and control socket.
type Services = Vec<(String, PathBuf)>;

/// Split `run_dir`'s bundle services into Windows services and machines
/// (`x-virtkit.persistent`), each in name order. Only bundles have a qemu-ga socket.
/// Keep machines in their own list and skip other Linux services running vk-agent.
fn run_services(run_dir: &Path) -> Result<(Services, Services)> {
    Ok(crate::vms::service_vms(run_dir)?
        .into_iter()
        .filter(|(_, control)| {
            control
                .with_file_name(crate::uefi::GUEST_AGENT_SOCKET)
                .exists()
        })
        .filter(|(_, control)| {
            control.with_file_name(crate::uefi::MACHINE).exists()
                || control
                    .parent()
                    .is_none_or(|dir| crate::diskagent::addr_if_any(dir).is_none())
        })
        .partition(|(_, control)| !control.with_file_name(crate::uefi::MACHINE).exists()))
}

/// Snapshot every running Windows service of the compose run in `run_dir` into
/// `out/<service>`, ending them. Every one is paused before any is saved, so the lab's machines
/// stop at one moment. A restore boots Linux services and machines separately. Machines
/// keep their own disks. On failure, try to resume unsaved services and report which
/// services ended.
pub fn snapshot_run(run_dir: &Path, out: &Path) -> Result<String> {
    // A stopped service leaves its socket behind.
    let (mut services, mut machines) = run_services(run_dir)?;
    services.retain(|(_, control)| crate::vms::vm_answers(control));
    machines.retain(|(_, control)| crate::vms::vm_answers(control));
    if services.is_empty() {
        bail!(
            "{} has no running Windows service to snapshot{}",
            run_dir.display(),
            if machines.is_empty() {
                ""
            } else {
                ". Services with `x-virtkit.persistent` enabled are skipped"
            }
        );
    }
    // Check every service before pausing or ending any of them. If a snapshot fails,
    // vk tries to resume each unsaved service, even if the user had paused it.
    for (name, control) in &services {
        crate::vmmctl::can_snapshot(control).with_context(|| format!("service {name}"))?;
    }
    create_private_dir(out)?;
    let mut ended = Vec::new();
    let Err(e) = snapshot_services(&services, out, &mut ended) else {
        return Ok(ended
            .iter()
            .map(|name| format!("snapshotted {name} into {}\n", out.join(name).display()))
            .chain(machines.iter().map(|(name, _)| {
                format!("{name} is a machine: left running, not in the snapshot\n")
            }))
            .collect());
    };
    let paused: Vec<&str> = services[ended.len()..]
        .iter()
        .filter(|(_, control)| {
            crate::vmmctl::request(control, "resume").is_err() && crate::vms::vm_answers(control)
        })
        .map(|(name, _)| name.as_str())
        .collect();
    let mut msg = format!("{e:#}");
    if ended.is_empty() {
        // It stays if it has a service's snapshot that was kept.
        let _ = std::fs::remove_dir(out);
    } else {
        msg += &format!(
            "; {} ended, snapshotted into {}",
            ended.join(", "),
            out.display()
        );
    }
    if !paused.is_empty() {
        msg += &format!(
            "; {} could not be resumed: stopping the run ends them",
            paused.join(", ")
        );
    }
    bail!("{msg}")
}

/// [`snapshot_run`]'s `services` into `out`, each pushed onto `ended` once saved.
fn snapshot_services(
    services: &[(String, PathBuf)],
    out: &Path,
    ended: &mut Vec<String>,
) -> Result<()> {
    for (name, control) in services {
        crate::vmmctl::request(control, "pause").with_context(|| format!("pausing {name}"))?;
    }
    for (name, control) in services {
        let dir = control.parent().context("the service's runtime dir")?;
        snapshot_vm(
            control,
            &out.join(name),
            |snapshot| service_machine(snapshot, dir),
            || !crate::vms::vm_answers(control),
            "stopping the run ends it",
        )
        .with_context(|| format!("snapshotting {name}"))?;
        ended.push(name.clone());
    }
    Ok(())
}

/// The snapshot of the compose service `service` in the fleet snapshot `dir`, if it has one.
pub fn service_snapshot(dir: &Path, service: &str) -> Option<PathBuf> {
    let bundle = dir.join(service);
    bundle
        .join(crate::uefi::MANIFEST)
        .is_file()
        .then(|| std::fs::canonicalize(&bundle).unwrap_or(bundle))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Record VM control requests and check snapshots have linked overlays and no `vm.json`
    /// yet; with `fail`, fail the snapshot.
    struct Fake {
        asked: Arc<Mutex<Vec<&'static str>>>,
        fail: bool,
        /// the VM booted through the paravirtual BIOS
        bios: bool,
        /// the VM has a display, so its memory cannot be saved
        display: bool,
    }

    impl crate::vmmctl::Control for Fake {
        fn pause(&self) -> Result<()> {
            self.asked.lock().unwrap().push("pause");
            Ok(())
        }

        fn resume(&self) -> Result<()> {
            self.asked.lock().unwrap().push("resume");
            Ok(())
        }

        fn can_snapshot(&self) -> Result<()> {
            if self.display {
                bail!("it has a display");
            }
            Ok(())
        }

        fn snapshot(&self, dir: &Path) -> Result<()> {
            self.asked.lock().unwrap().push("snapshot");
            assert_eq!(std::fs::read(dir.join("disk0.qcow2")).unwrap(), b"0");
            assert_eq!(std::fs::read(dir.join("disk1.qcow2")).unwrap(), b"1");
            assert!(!dir.join(crate::uefi::MANIFEST).exists());
            if self.fail {
                bail!("no space left");
            }
            // libkrun saves the UEFI guest's TPM state. The BIOS guest has no TPM.
            let tpm = if self.bios {
                serde_json::Value::Null
            } else {
                serde_json::json!({})
            };
            let state = serde_json::json!({
                "legacy": {"tpm": tpm},
                "cpu": {"vcpus": [{}]},
                "memory": [{"len": 1u64 << 30}],
                "pci": [{"device_type": 5}],
                "bios": self.bios,
            });
            std::fs::write(dir.join("state.json"), state.to_string())?;
            Ok(())
        }

        fn quit(&self) -> Result<()> {
            self.asked.lock().unwrap().push("quit");
            Ok(())
        }
    }

    /// A run directory with two overlays and a [`Fake`] VM on its control socket.
    struct Run {
        dir: PathBuf,
        control: PathBuf,
        asked: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Run {
        fn new(name: &str, fail: bool) -> Run {
            Run::booted(name, fail, false)
        }

        fn booted(name: &str, fail: bool, bios: bool) -> Run {
            Run::with(name, |asked| Fake {
                asked,
                fail,
                bios,
                display: false,
            })
        }

        fn with(name: &str, fake: impl FnOnce(Arc<Mutex<Vec<&'static str>>>) -> Fake) -> Run {
            let dir = std::env::temp_dir().join(format!("vk-snap-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let work = dir.join("run");
            std::fs::create_dir_all(&work).unwrap();
            std::fs::write(work.join("disk0.qcow2"), "0").unwrap();
            std::fs::write(work.join("disk1.qcow2"), "1").unwrap();
            std::fs::write(work.join(crate::uefi::SYSTEM_UUID), [7u8; 16]).unwrap();
            std::fs::write(work.join(crate::uefi::UEFI_VARS), "vars").unwrap();
            std::fs::write(work.join(crate::uefi::TPM_STATE), "tpm").unwrap();
            std::fs::write(work.join(crate::uefi::RECLAIM_POLICY), "25%").unwrap();
            std::fs::write(work.join(crate::uefi::BALLOON_SIZING), "").unwrap();
            let control = work.join(crate::vmm::CONTROL_SOCKET);
            let asked = Arc::new(Mutex::new(Vec::new()));
            crate::vmmctl::serve(&control, fake(asked.clone())).unwrap();
            Run {
                dir,
                control,
                asked,
            }
        }

        fn snapshot(&self, out: &Path) -> Result<()> {
            let machine = |_: &Path| {
                Ok(Machine {
                    cpus: Some(2),
                    mem: Some("4G".into()),
                    addr: Some(Ipv4Addr::new(192, 168, 127, 2)),
                })
            };
            let ended = || self.asked.lock().unwrap().contains(&"quit");
            snapshot_vm(&self.control, out, machine, ended, "resume it")
        }

        fn asked(&self) -> Vec<&'static str> {
            self.asked.lock().unwrap().clone()
        }

        /// Snapshot into `out` a VM whose end does `end` to its run directory.
        fn snapshot_ending(&self, out: &Path, end: impl Fn(&Path)) -> Result<()> {
            let machine = |_: &Path| {
                Ok(Machine {
                    cpus: None,
                    mem: None,
                    addr: None,
                })
            };
            let ended = || {
                end(&self.dir.join("run"));
                true
            };
            snapshot_vm(&self.control, out, machine, ended, "resume it")
        }

        fn has_disks(&self) -> bool {
            let work = self.dir.join("run");
            work.join("disk0.qcow2").exists() && work.join("disk1.qcow2").exists()
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_snapshot_takes_the_vms_overlays_and_ends_it() {
        let run = Run::new("ok", false);
        let out = run.dir.join("snaps/one");
        run.snapshot(&out).unwrap();
        assert_eq!(run.asked(), ["snapshot", "quit"]);
        assert!(!run.has_disks());
        assert_eq!(std::fs::read(out.join("disk1.qcow2")).unwrap(), b"1");
        assert_eq!(
            std::fs::read(out.join(crate::uefi::SYSTEM_UUID)).unwrap(),
            [7u8; 16]
        );
        assert_eq!(
            std::fs::read(out.join(crate::uefi::UEFI_VARS)).unwrap(),
            b"vars"
        );
        // The machine's TPM goes with it, in the snapshot's state.json, not as a file.
        assert!(!out.join(crate::uefi::TPM_STATE).exists());
        for kept in [crate::uefi::UEFI_VARS, crate::uefi::TPM_STATE] {
            assert!(!run.dir.join("run").join(kept).exists());
        }
        assert!(!out.join(PENDING).exists());
        let bundle = crate::uefi::Bundle::open(&out).unwrap();
        assert_eq!(
            bundle.manifest.uefi_vars.as_deref(),
            Some(Path::new(crate::uefi::UEFI_VARS))
        );
        assert!(bundle.manifest.tpm);
        assert!(bundle.manifest.balloon);
        assert_eq!(bundle.manifest.reclaim.as_deref(), Some("25%"));
        assert_eq!(bundle.manifest.cpus, Some(2));
        assert_eq!(bundle.manifest.mem.as_deref(), Some("4G"));
        assert_eq!(
            bundle.manifest.snapshot,
            Some(crate::uefi::SnapshotInfo {
                addr: Some(Ipv4Addr::new(192, 168, 127, 2)),
                tap: None,
                balloon_sizing: true,
            })
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    /// `reclaim` alone does not tell: the default is recorded there too.
    #[test]
    fn a_snapshot_of_a_vm_whose_balloon_was_not_sized_says_so() {
        let run = Run::new("unsized", false);
        std::fs::remove_file(run.dir.join("run").join(crate::uefi::BALLOON_SIZING)).unwrap();
        let out = run.dir.join("snap");
        run.snapshot(&out).unwrap();
        let manifest = crate::uefi::Bundle::open(&out).unwrap().manifest;
        assert!(manifest.reclaim.is_some());
        assert!(!manifest.snapshot.unwrap().balloon_sizing);
    }

    #[test]
    fn a_snapshot_of_a_bios_guest_restores_through_the_bios() {
        let uefi = Run::new("uefi-fw", false);
        let out = uefi.dir.join("snap");
        uefi.snapshot(&out).unwrap();
        let bundle = crate::uefi::Bundle::open(&out).unwrap();
        assert_eq!(bundle.manifest.firmware, crate::uefi::Firmware::Uefi);
        assert!(bundle.manifest.uefi_vars.is_some());
        // The BIOS guest's run directory contains a stray UEFI variable store.
        let bios = Run::booted("bios-fw", false, true);
        let out = bios.dir.join("snap");
        bios.snapshot(&out).unwrap();
        let bundle = crate::uefi::Bundle::open(&out).unwrap();
        assert_eq!(bundle.manifest.firmware, crate::uefi::Firmware::Bios);
        assert!(bundle.manifest.uefi_vars.is_none());
        assert!(!out.join(crate::uefi::UEFI_VARS).exists());
    }

    #[test]
    fn a_snapshot_of_a_tap_guest_records_its_tap() {
        let run = Run::new("tap", false);
        let tap =
            crate::net::TapNet::new("vktap0", Some("52:54:00:00:00:01"), None, None, &[]).unwrap();
        crate::uefi::record_tap(&run.dir.join("run"), Some(&tap)).unwrap();
        let out = run.dir.join("out");
        run.snapshot(&out).unwrap();
        let bundle = crate::uefi::Bundle::open(&out).unwrap();
        assert_eq!(bundle.manifest.snapshot.unwrap().tap, Some(tap));
    }

    #[test]
    fn an_existing_out_is_refused_before_the_vm_is_asked_anything() {
        let run = Run::new("exists", false);
        let out = run.dir.join("out");
        std::fs::create_dir(&out).unwrap();
        let err = run.snapshot(&out).unwrap_err();
        assert!(format!("{err:#}").contains("exists"), "{err:#}");
        assert!(run.asked().is_empty());
        assert!(out.is_dir());
        assert!(run.has_disks());
    }

    #[test]
    fn a_vm_on_its_persistent_bundles_disks_is_refused_before_it_is_asked_anything() {
        let run = Run::new("persistent", false);
        let work = run.dir.join("run");
        crate::uefi::remove_files(&work, ["disk0.qcow2", "disk1.qcow2"]).unwrap();
        std::fs::write(work.join(crate::uefi::PERSISTENT), "").unwrap();
        let out = run.dir.join("out");
        let err = run.snapshot(&out).unwrap_err();
        assert!(format!("{err:#}").contains("persistent"), "{err:#}");
        assert!(run.asked().is_empty());
        assert!(!out.exists());
    }

    #[test]
    fn a_failed_snapshot_resumes_the_vm_and_leaves_nothing_behind() {
        let run = Run::new("fail", true);
        let out = run.dir.join("out");
        let err = run.snapshot(&out).unwrap_err();
        assert!(format!("{err:#}").contains("no space left"), "{err:#}");
        assert_eq!(run.asked(), ["snapshot", "resume"]);
        assert!(!out.exists());
        assert!(run.has_disks());
    }

    #[test]
    fn a_snapshot_outlives_a_run_that_removes_its_directory() {
        let run = Run::new("ephemeral", false);
        let out = run.dir.join("out");
        run.snapshot_ending(&out, |work| std::fs::remove_dir_all(work).unwrap())
            .unwrap();
        assert_eq!(std::fs::read(out.join("disk1.qcow2")).unwrap(), b"1");
        crate::uefi::Bundle::open(&out).unwrap();
    }

    #[test]
    fn a_failed_snapshot_keeps_the_last_links_to_the_disks() {
        let run = Run::new("last-link", false);
        let out = run.dir.join("out");
        // The first disk moves; a directory under the second one's name cannot be unlinked.
        let end = |work: &Path| {
            std::fs::remove_file(work.join("disk1.qcow2")).unwrap();
            std::fs::create_dir(work.join("disk1.qcow2")).unwrap();
        };
        let err = format!("{:#}", run.snapshot_ending(&out, end).unwrap_err());
        assert!(err.contains("is kept") && err.contains(PENDING), "{err}");
        assert_eq!(std::fs::read(out.join("disk0.qcow2")).unwrap(), b"0");
        assert_eq!(std::fs::read(out.join("disk1.qcow2")).unwrap(), b"1");
        std::fs::rename(out.join(PENDING), out.join(crate::uefi::MANIFEST)).unwrap();
        crate::uefi::Bundle::open(&out).unwrap();
    }

    #[test]
    fn a_failed_run_snapshot_keeps_that_of_a_service_still_ending() {
        for fail in [true, false] {
            let run = Run::new(&format!("service-{fail}"), fail);
            let service = run.dir.join("svc-win");
            std::fs::rename(run.dir.join("run"), &service).unwrap();
            std::fs::write(service.join(crate::uefi::GUEST_AGENT_SOCKET), "").unwrap();
            std::fs::write(
                service.join(crate::bundle::service::ADDRESS),
                "192.168.127.3",
            )
            .unwrap();
            let out = run.dir.join("out");
            // The fake VM answers on after `quit`.
            let err = format!("{:#}", snapshot_run(&run.dir, &out).unwrap_err());
            assert_eq!(err.contains("is kept"), !fail, "{err}");
            assert_eq!(out.join("win").join(PENDING).exists(), !fail);
            assert_eq!(out.join("win/disk1.qcow2").exists(), !fail);
            assert_eq!(out.exists(), !fail);
        }
    }

    /// One service that cannot be saved must not end the others. Services that the user paused
    /// stay paused.
    #[test]
    fn a_service_with_a_display_is_refused_before_any_service_is_paused() {
        let headless = Run::new("headless", false);
        let shown = Run::with("shown", |asked| Fake {
            asked,
            fail: false,
            bios: false,
            display: true,
        });
        for (name, run) in [("a", &headless), ("b", &shown)] {
            let service = headless.dir.join(format!("svc-{name}"));
            std::fs::rename(run.dir.join("run"), &service).unwrap();
            std::fs::write(service.join(crate::uefi::GUEST_AGENT_SOCKET), "").unwrap();
        }
        let out = headless.dir.join("out");
        let err = format!("{:#}", snapshot_run(&headless.dir, &out).unwrap_err());
        assert_eq!(err, "service b: it has a display");
        assert!(!out.exists());
        assert!(headless.asked().is_empty());
        assert!(shown.asked().is_empty());
    }

    #[test]
    fn a_vm_with_a_display_is_refused_without_being_resumed() {
        let run = Run::with("shown-alone", |asked| Fake {
            asked,
            fail: false,
            bios: false,
            display: true,
        });
        let out = run.dir.join("out");
        let err = format!("{:#}", run.snapshot(&out).unwrap_err());
        assert_eq!(err, "it has a display");
        assert!(run.asked().is_empty() && !out.exists() && run.has_disks());
    }

    #[test]
    fn a_service_snapshot_records_its_vcpus_ram_and_address() {
        let dir = std::env::temp_dir().join(format!("vk-snapshot-machine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            r#"{"version":1,"cpu":{"vm":{},"vcpus":[{},{}]},"memory":[
                {"guest_addr":0,"len":3221225472},{"guest_addr":4294967296,"len":0}]}"#,
        )
        .unwrap();
        assert!(service_machine(&dir, &dir).is_err());
        std::fs::write(dir.join(crate::bundle::service::ADDRESS), "192.168.127.3").unwrap();
        let machine = service_machine(&dir, &dir).unwrap();
        assert_eq!(machine.cpus, Some(2));
        assert_eq!(machine.mem.as_deref(), Some("3072M"));
        assert_eq!(machine.addr, Some(Ipv4Addr::new(192, 168, 127, 3)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_has_a_virtio_rng_only_if_the_snapshot_had_one() {
        let dir = std::env::temp_dir().join(format!("vk-snapshot-rng-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Block, net and console: a Windows guest snapshotted before it had a virtio-rng.
        std::fs::write(
            dir.join("state.json"),
            r#"{"pci":[{"device_type":2},{"device_type":1},{"device_type":3}]}"#,
        )
        .unwrap();
        assert!(!has_rng(&dir).unwrap());
        std::fs::write(
            dir.join("state.json"),
            r#"{"pci":[{"device_type":2},{"device_type":1},{"device_type":4}]}"#,
        )
        .unwrap();
        assert!(has_rng(&dir).unwrap());
        std::fs::write(dir.join("state.json"), r#"{"version":1}"#).unwrap();
        assert!(has_rng(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_services_with_a_qemu_ga_socket_are_a_runs_windows_services() {
        let dir = std::env::temp_dir().join(format!("vk-snapshot-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for svc in [
            "svc-dc",
            "svc-member1",
            "svc-nas",
            "svc-old",
            "svc-web",
            "svc-db",
            "other",
        ] {
            std::fs::create_dir_all(dir.join(svc)).unwrap();
        }
        // A Windows service needs both sockets. Only dc, member1, nas and old have both.
        for svc in [
            "svc-member1",
            "svc-dc",
            "svc-nas",
            "svc-old",
            "svc-db",
            "other",
        ] {
            std::fs::write(dir.join(svc).join(crate::vmm::CONTROL_SOCKET), "").unwrap();
        }
        for svc in ["svc-member1", "svc-dc", "svc-nas", "svc-old", "svc-web"] {
            std::fs::write(dir.join(svc).join(crate::uefi::GUEST_AGENT_SOCKET), "").unwrap();
        }
        // A machine has both too, and is told apart.
        std::fs::write(dir.join("svc-nas").join(crate::uefi::MACHINE), "").unwrap();
        // Both nas and old run vk-agent. Only nas is listed because it is a machine.
        for svc in ["svc-nas", "svc-old"] {
            std::fs::write(dir.join(svc).join(crate::diskagent::DISK), "").unwrap();
        }
        let names =
            |services: Services| -> Vec<String> { services.into_iter().map(|s| s.0).collect() };
        let (windows, machines) = run_services(&dir).unwrap();
        assert_eq!(names(machines), ["nas"]);
        assert_eq!(names(windows), ["dc", "member1"]);
        // A missing run directory must return an error instead of an empty list.
        let err = run_services(&dir.join("gone")).unwrap_err();
        assert!(format!("{err:#}").contains("reading"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
