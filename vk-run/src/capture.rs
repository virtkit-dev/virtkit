//! `vk snapshot --offline`: the disks of a bundle VM powered off for it, as a new bundle.
//!
//! `vk snapshot` creates the bundle's directory, links the VM's disk overlays there, leaves the
//! directory's path in the run directory ([`REQUEST`]) and stops the run. The run knows how its
//! guest went down: after a clean power-off it writes `vm.json`, else why not ([`REFUSAL`]).
//! Until `vm.json` is written, the run directory keeps the disks too.

use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::uefi::{self, Bundle, Firmware};
use crate::vms::VmEntry;

/// In the run directory: the path of the bundle to write when the VM has stopped.
const REQUEST: &str = ".virtkit-capture";

/// In the bundle's directory: why the run did not write its `vm.json`.
const REFUSAL: &str = "refused";

/// How long the run may take to stop its guest and answer: longer than it gives the guest.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const _: () = assert!(
    TIMEOUT.as_secs() > crate::winsvc::STOP_GRACE.as_secs() + 2 * uefi::QUIT_GRACE.as_secs()
);

/// Stop the bundle VM `entry` and make `out`, a bundle of its disks. A failure removes `out`;
/// the run directory then keeps the disks, for as long as it stays.
pub fn capture(entry: &VmEntry, out: &Path) -> Result<()> {
    capture_with(entry, out, || {
        let (said, down) = crate::vms::stop_entry(entry, TIMEOUT.as_secs())
            .context("another run has taken its directory")?;
        if !down {
            bail!("{}", said.trim());
        }
        Ok(())
    })
}

/// [`capture`], with `stop` ending the run.
fn capture_with(entry: &VmEntry, out: &Path, stop: impl FnOnce() -> Result<()>) -> Result<()> {
    let source = entry.bundle.as_deref().with_context(|| {
        format!(
            "{} (pid {}) cannot be captured: only a bundle VM started by this version of vk or a \
             later one can",
            entry.label, entry.pid
        )
    })?;
    let bundle = Bundle::open(source)?;
    if bundle.manifest.persistent {
        bail!(
            "the VM writes the disks of its persistent bundle themselves: once it is stopped, \
             copy {}",
            source.display()
        );
    }
    if bundle.manifest.tpm {
        bail!("the VM has a TPM, whose secrets a second machine could not open");
    }
    let work = &entry.state_dir;
    let _lock = crate::snapshot::lock(work)?;
    crate::snapshot::create_private_dir(out)?;
    let captured = (|| {
        let out = std::fs::canonicalize(out)?;
        crate::snapshot::link_disks(&overlays(work, &bundle), &out)?;
        let request = work.join(REQUEST);
        vk_fs::write_atomic(&request, out.as_os_str().as_bytes(), 0o600)?;
        let stopped = stop();
        let _ = std::fs::remove_file(&request);
        if out.join(uefi::MANIFEST).exists() {
            return Ok(());
        }
        if let Ok(why) = std::fs::read_to_string(out.join(REFUSAL)) {
            bail!("the VM is stopped, but not captured: {why}");
        }
        stopped?;
        bail!("the run ended without answering")
    })();
    if captured.is_err() {
        let _ = std::fs::remove_dir_all(out);
    }
    captured
}

/// The overlays in `work` of `bundle`'s disks.
fn overlays(work: &Path, bundle: &Bundle) -> Vec<PathBuf> {
    (0..bundle.manifest.disks.len())
        .map(|i| work.join(format!("disk{i}.qcow2")))
        .collect()
}

/// Forget a request made to an earlier run in `work`.
pub fn clear(work: &Path) -> Result<()> {
    uefi::remove_files(work, [REQUEST])
}

/// Answer the request there may be in `work`, the directory of a run of `bundle` with `cpus`
/// and `mem`, whose VMM has exited. `off` is an error unless the guest powered off cleanly.
pub fn answer(work: &Path, bundle: &Bundle, cpus: u32, mem: &str, off: Result<()>) {
    let Ok(out) = std::fs::read(work.join(REQUEST)) else {
        return;
    };
    let out = PathBuf::from(std::ffi::OsString::from_vec(out));
    let written = off.and_then(|()| write_bundle(work, bundle, cpus, mem, &out));
    if let Err(e) = written
        && let Err(e) = std::fs::write(out.join(REFUSAL), format!("{e:#}"))
    {
        eprintln!("virtkit: answering vk snapshot in {}: {e}", out.display());
    }
}

/// Whether `a` and `b` are links to one file.
fn same_file(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (std::fs::symlink_metadata(a)?, std::fs::symlink_metadata(b)?);
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

/// Make a bundle of `out`, which holds links to the overlays in `work`: `bundle`'s machine, of
/// its size in this run, from these disks. The overlays then leave `work`, whose next run
/// would write to them.
fn write_bundle(work: &Path, bundle: &Bundle, cpus: u32, mem: &str, out: &Path) -> Result<()> {
    let disks = overlays(work, bundle);
    let names: Vec<&str> = (disks.iter())
        .filter_map(|disk| disk.file_name()?.to_str())
        .collect();
    for (disk, name) in disks.iter().zip(&names) {
        if !same_file(disk, &out.join(name)).unwrap_or(false) {
            bail!("{} does not hold the VM's {name}", out.display());
        }
    }
    let path = bundle.dir.join(uefi::MANIFEST);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut manifest: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let fields = manifest.as_object_mut().context("vm.json is no object")?;
    fields.insert("disks".into(), names.clone().into());
    fields.insert("cpus".into(), cpus.into());
    fields.insert("mem".into(), mem.into());
    // Of a run that began from a memory snapshot.
    fields.remove("snapshot");
    fields.remove("uefi_vars");
    // A VM restored from a memory snapshot may have none.
    let vars = work.join(uefi::UEFI_VARS);
    if bundle.manifest.firmware == Firmware::Uefi && vars.exists() {
        std::fs::copy(&vars, out.join(uefi::UEFI_VARS)).context("copying the UEFI variables")?;
        fields.insert("uefi_vars".into(), uefi::UEFI_VARS.into());
    }
    let manifest = serde_json::to_string_pretty(&manifest)?;
    let path = out.join(uefi::MANIFEST);
    vk_fs::write_atomic(&path, manifest.as_bytes(), 0o600)?;
    let identity = [uefi::UEFI_VARS, uefi::GENERATION_ID, uefi::SYSTEM_UUID];
    let left = uefi::remove_files(work, names.iter().copied().chain(identity));
    if left.is_err() {
        // `work` keeps its machine, whole: the next run there would write to the bundle's disks.
        std::fs::remove_file(&path)?;
        for (disk, name) in disks.iter().zip(&names).filter(|(disk, _)| !disk.exists()) {
            std::fs::hard_link(out.join(name), disk)
                .with_context(|| format!("putting {} back", disk.display()))?;
        }
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testtmp::Scratch;

    /// A run of a one-disk bundle, in `run`, with the bundle in `source`.
    fn run_of(dir: &Scratch, manifest: &str) -> VmEntry {
        let (work, source) = (dir.join("run"), dir.join("source"));
        for made in [&work, &source] {
            std::fs::create_dir(made).unwrap();
        }
        std::fs::write(source.join(uefi::MANIFEST), manifest).unwrap();
        for file in ["disk0.qcow2", uefi::UEFI_VARS, uefi::SYSTEM_UUID] {
            std::fs::write(work.join(file), file).unwrap();
        }
        let mut entry = crate::vms::testutil::entry(work, None);
        entry.bundle = Some(source);
        entry
    }

    /// Capture `entry` into `out`, its run answering with `off`.
    fn capture_off(entry: &VmEntry, out: &Path, off: Result<()>) -> Result<()> {
        capture_with(entry, out, || {
            let bundle = Bundle::open(entry.bundle.as_deref().unwrap())?;
            answer(&entry.state_dir, &bundle, 3, "6G", off);
            Ok(())
        })
    }

    const UEFI: &str = r#"{"firmware": "uefi", "cpus": 2, "mem": "4G", "disks": ["d.qcow2"],
        "agent": "vk-agent", "balloon": true, "snapshot": {"addr": null}}"#;

    #[test]
    fn a_clean_stop_leaves_a_bundle_of_the_disks() {
        let dir = Scratch::dir("capture");
        let entry = run_of(&dir, UEFI);
        let out = dir.join("new/out");
        capture_off(&entry, &out, Ok(())).unwrap();

        let captured = Bundle::open(&out).unwrap();
        let manifest = &captured.manifest;
        assert_eq!(
            (manifest.cpus, manifest.mem.as_deref()),
            (Some(3), Some("6G"))
        );
        assert_eq!(manifest.agent, uefi::Agent::VkAgent);
        assert!(manifest.balloon && manifest.snapshot.is_none());
        let disks = captured.disks().unwrap();
        assert_eq!(disks.len(), 1);
        assert_eq!(std::fs::read(&disks[0]).unwrap(), b"disk0.qcow2");
        let vars = manifest.uefi_vars.as_ref().unwrap();
        let vars = std::fs::read(out.join(vars)).unwrap();
        assert_eq!(vars, uefi::UEFI_VARS.as_bytes());
        // The next run in the directory starts from the source bundle, as another machine.
        for gone in ["disk0.qcow2", uefi::UEFI_VARS, uefi::SYSTEM_UUID, REQUEST] {
            assert!(!entry.state_dir.join(gone).exists(), "{gone}");
        }
    }

    #[test]
    fn no_bundle_is_left_without_a_clean_stop() {
        let dir = Scratch::dir("capture-refused");
        let entry = run_of(&dir, UEFI);
        let out = dir.join("out");
        let killed = || Err(anyhow::anyhow!("the guest was ended"));
        // The run powered off cleanly, but what it finds in `out` was changed.
        let changed = |change: &dyn Fn(), restore: &dyn Fn()| {
            capture_with(&entry, &out, || {
                change();
                let bundle = Bundle::open(entry.bundle.as_deref().unwrap())?;
                answer(&entry.state_dir, &bundle, 3, "6G", Ok(()));
                restore();
                Ok(())
            })
        };
        let manifest = out.join(uefi::MANIFEST);
        let unwritable = changed(&|| std::fs::create_dir(&manifest).unwrap(), &|| {
            std::fs::remove_dir(&manifest).unwrap()
        });
        let no_disk = changed(
            &|| std::fs::remove_file(out.join("disk0.qcow2")).unwrap(),
            &|| {},
        );
        let cases = [
            ("the guest was ended", capture_off(&entry, &out, killed())),
            ("without answering", capture_with(&entry, &out, || Ok(()))),
            ("not captured", unwritable),
            ("does not hold the VM's disk0.qcow2", no_disk),
        ];
        for (want, got) in cases {
            let e = format!("{:#}", got.unwrap_err());
            assert!(e.contains(want), "{e}");
        }
        assert!(!out.exists());
        assert!(entry.state_dir.join("disk0.qcow2").exists());
        assert!(!entry.state_dir.join(REQUEST).exists());
    }

    /// Either kind of snapshot keeps the other out.
    #[test]
    fn one_snapshot_at_a_time() {
        let dir = Scratch::dir("capture-two");
        let entry = run_of(&dir, UEFI);
        let _first = crate::snapshot::lock(&entry.state_dir).unwrap();
        let out = dir.join("out");
        let e = capture_with(&entry, &out, || panic!("stopped")).unwrap_err();
        assert!(format!("{e:#}").contains("another snapshot"), "{e:#}");
        assert!(!out.exists());
    }

    /// Refused before the VM is stopped.
    #[test]
    fn some_machines_cannot_be_captured() {
        let refused = |name: &str, manifest: &str, bundle: bool| {
            let dir = Scratch::dir(name);
            let mut entry = run_of(&dir, manifest);
            entry.bundle = entry.bundle.filter(|_| bundle);
            let out = dir.join("out");
            let e = capture_with(&entry, &out, || panic!("stopped")).unwrap_err();
            assert!(!out.exists());
            format!("{e:#}")
        };
        let tpm = r#"{"firmware": "uefi", "disks": ["d"], "tpm": true}"#;
        assert!(refused("capture-tpm", tpm, true).contains("TPM"));
        let persistent = r#"{"firmware": "bios", "disks": ["d"], "persistent": true}"#;
        assert!(refused("capture-persistent", persistent, true).contains("persistent"));
        assert!(refused("capture-image", UEFI, false).contains("only a bundle VM"));
    }
}
