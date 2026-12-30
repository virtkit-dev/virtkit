//! `vk snapshot --offline`: the disks of a bundle VM powered off for it, as a new bundle.
//!
//! `vk snapshot` creates the bundle's directory with links to the VM's disk overlays and a manifest
//! that does not boot yet ([`PENDING`]), leaves the directory's path in the run directory
//! ([`REQUEST`]) and stops the run. The run takes the request and, as it knows how its guest went
//! down, completes the bundle after a clean power-off, else says why not ([`REFUSAL`]). The disks
//! leave the run directory before `vm.json` appears ([`hand_over`]): a bundle that boots never
//! shares them with a run directory.

use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::uefi::{self, Bundle, Firmware};
use crate::vms::VmEntry;

/// In the run directory: the path of the bundle to write when the VM has stopped.
const REQUEST: &str = ".virtkit-capture";

/// In the bundle's directory: why the run did not write its `vm.json`.
const REFUSAL: &str = "refused";

/// In the bundle's directory: its `vm.json` while the run directory may still hold the disks.
/// Renaming it by hand recovers a capture or snapshot that failed.
pub const PENDING: &str = "vm.json.pending";

/// How long the run may take to stop its guest and answer: longer than it gives the guest.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const _: () = assert!(
    TIMEOUT.as_secs()
        > crate::bundle::service::STOP_GRACE.as_secs() + 2 * uefi::QUIT_GRACE.as_secs()
);

/// Stop the bundle VM `entry` and make `out`, a bundle of its disks. A failure removes `out` unless
/// it may hold the last link to a disk: the run directory lacks one, or stopping the run failed.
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
    let out = std::fs::canonicalize(out)?;
    let request = work.join(REQUEST);
    let disks = overlays(work, &bundle);
    let asked = (|| {
        crate::bundle::build::carry_record(&bundle.dir, &out)?;
        let names = crate::snapshot::link_disks(&disks, &out)?;
        write_pending(
            work,
            &bundle,
            entry.cpus,
            entry.mem.as_deref(),
            &names,
            &out,
        )?;
        vk_fs::write_atomic(&request, out.as_os_str().as_bytes(), 0o600)
    })();
    if let Err(e) = asked {
        // The guest may have powered off by itself meanwhile, and its run removed its directory.
        if has_last_link(&disks, &out) {
            bail!("{e:#}; {}", kept(work, &out));
        }
        let _ = std::fs::remove_dir_all(&out);
        return Err(e);
    }
    let stopped = stop();
    // Taken back, the request is never answered, however late the run ends.
    let _ = std::fs::remove_file(&request);
    if out.join(uefi::MANIFEST).exists() {
        return Ok(());
    }
    let refusal = std::fs::read_to_string(out.join(REFUSAL)).ok();
    // A run still there may yet move the disks, or remove its directory as it ends.
    let kept = if stopped.is_err() || has_last_link(&disks, &out) {
        kept(work, &out)
    } else {
        let _ = std::fs::remove_dir_all(&out);
        format!("the VM's disks are still in {}", work.display())
    };
    match (refusal, stopped) {
        (Some(why), _) => bail!("the VM is stopped, but not captured: {why}; {kept}"),
        (None, Err(e)) => bail!("{e:#}; {kept}"),
        (None, Ok(())) => bail!(
            "the VM is stopped, but not captured: its run did not say why, though its output may; \
             {kept}"
        ),
    }
}

/// Whether `out` has a link to one of `disks`, the overlays in a run directory, that is no longer
/// there.
pub fn has_last_link(disks: &[PathBuf], out: &Path) -> bool {
    (disks.iter())
        .filter_map(|disk| Some((disk, out.join(disk.file_name()?))))
        .any(|(disk, link)| link.exists() && !same_file(disk, &link))
}

/// Say that `out` stays after a failure, and how to use it if its manifest is written.
pub fn kept(work: &Path, out: &Path) -> String {
    let mut said = format!(
        "{} is kept, as it may hold the only copy of the VM's disks",
        out.display()
    );
    if out.join(PENDING).exists() {
        said += &format!(
            ". Once the run has ended, if {} has none of them, rename {PENDING} to {} in the kept \
             directory to run them as they are",
            work.display(),
            uefi::MANIFEST
        );
    }
    said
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

/// As the run in `work` ends, forget the request of a `vk snapshot` that died: a live one holds the
/// lock. One that dies after this check is answered.
pub fn drop_abandoned(work: &Path) {
    let request = work.join(REQUEST);
    if request.exists() && crate::snapshot::lock(work).is_ok() {
        eprintln!("virtkit: ignoring an interrupted `vk snapshot --offline`");
        // If this fails, the request is answered: the disks are in the bundle, which boots.
        let _ = std::fs::remove_file(&request);
    }
}

/// Answer the request there may be in `work`, the directory of a run of `bundle` with `cpus`
/// and `mem`, whose VMM has exited. `off` is an error unless the guest powered off cleanly.
pub fn answer(work: &Path, bundle: &Bundle, cpus: u32, mem: &str, off: Result<()>) {
    let request = work.join(REQUEST);
    let Ok(out) = std::fs::read(&request) else {
        return;
    };
    // Whoever removes the request has it: `vk snapshot` may have given up.
    if std::fs::remove_file(&request).is_err() {
        return;
    }
    let out = PathBuf::from(std::ffi::OsString::from_vec(out));
    let Err(e) = off.and_then(|()| write_bundle(work, bundle, cpus, mem, &out)) else {
        return;
    };
    let why = format!("{e:#}");
    if let Err(e) = vk_fs::write_atomic(&out.join(REFUSAL), why.as_bytes(), 0o600) {
        eprintln!("virtkit: the VM is not captured: {why} (vk snapshot could not be told: {e:#})");
    }
}

/// Whether `a` and `b` are links to one file. False if either is missing.
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Make `out`, which holds links to the overlays in `work`, a bundle of `bundle`'s machine with
/// these disks and its size in this run. The disks leave `work`, whose next run would write to
/// them, and so does the machine's identity.
fn write_bundle(work: &Path, bundle: &Bundle, cpus: u32, mem: &str, out: &Path) -> Result<()> {
    let disks = overlays(work, bundle);
    let names: Vec<String> = (disks.iter())
        .filter_map(|disk| Some(disk.file_name()?.to_str()?.to_string()))
        .collect();
    for (disk, name) in disks.iter().zip(&names) {
        if !same_file(disk, &out.join(name)) {
            bail!("{} does not hold the VM's {name}", out.display());
        }
    }
    // Again: the guest may have changed its UEFI variables since.
    write_pending(work, bundle, Some(cpus), Some(mem), &names, out)?;
    hand_over(work, out, &names, |pending, manifest| {
        std::fs::rename(pending, manifest)
    })?;
    let identity = [uefi::UEFI_VARS, uefi::GENERATION_ID, uefi::SYSTEM_UUID];
    if let Err(e) = uefi::remove_files(work, identity) {
        // The bundle is whole all the same.
        eprintln!("virtkit: warning: the next run keeps this machine's identity: {e:#}");
    }
    Ok(())
}

/// Write to `out` the [`PENDING`] manifest of a bundle of the disks `names`: `bundle`'s machine
/// run in `work`, with its UEFI variables.
fn write_pending(
    work: &Path,
    bundle: &Bundle,
    cpus: Option<u32>,
    mem: Option<&str>,
    names: &[String],
    out: &Path,
) -> Result<()> {
    let path = bundle.dir.join(uefi::MANIFEST);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut manifest: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let fields = manifest.as_object_mut().context("vm.json is no object")?;
    fields.insert("disks".into(), names.into());
    if let Some(cpus) = cpus {
        fields.insert("cpus".into(), cpus.into());
    }
    if let Some(mem) = mem {
        fields.insert("mem".into(), mem.into());
    }
    // `vm.json` may have changed since the VM started. Keep the running VM's boot setting
    // and record the original ISO images by absolute path in the new bundle.
    fields.remove("cdroms");
    fields.remove("boot");
    if !bundle.manifest.cdroms.is_empty() {
        let cdroms: Vec<_> = bundle
            .manifest
            .cdroms
            .iter()
            .map(|iso| bundle.dir.join(iso))
            .collect();
        fields.insert("cdroms".into(), serde_json::to_value(cdroms)?);
        fields.insert("boot".into(), serde_json::to_value(bundle.manifest.boot)?);
    }
    // Of a run that began from a memory snapshot.
    fields.remove("snapshot");
    fields.remove("uefi_vars");
    // A VM restored from a memory snapshot may have none.
    let vars = work.join(uefi::UEFI_VARS);
    if bundle.manifest.firmware == Firmware::Uefi && vars.exists() {
        let store = std::fs::read(&vars).with_context(|| format!("reading {}", vars.display()))?;
        uefi::write_vars(&out.join(uefi::UEFI_VARS), &store)
            .context("copying the UEFI variables")?;
        fields.insert("uefi_vars".into(), uefi::UEFI_VARS.into());
    }
    let manifest = serde_json::to_string_pretty(&manifest)?;
    vk_fs::write_atomic(&out.join(PENDING), manifest.as_bytes(), 0o600)
}

/// Unlink the disks `names` from `work`, then let `publish` rename `out`'s [`PENDING`] manifest to
/// `vm.json`; on failure, put the disks back. Each step is on disk before the next, so a crash
/// leaves no bundle that boots and shares a disk with `work`. Disks are unlinked first to last and
/// put back last to first: a crash partway leaves `work` without its first disks, which its next
/// run refuses ([`uefi::machine_files`]).
fn hand_over(
    work: &Path,
    out: &Path,
    names: &[String],
    publish: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    let manifest = out.join(uefi::MANIFEST);
    let handed = (|| {
        uefi::sync_dir(out)?;
        uefi::sync_dir(out.parent().context("a bundle in a directory")?)?;
        uefi::remove_files(work, names)?;
        uefi::sync_dir(work)?;
        publish(&out.join(PENDING), &manifest)
            .with_context(|| format!("writing {}", manifest.display()))
    })();
    if let Err(e) = handed {
        for name in names.iter().rev() {
            let disk = work.join(name);
            if let Err(back) = std::fs::hard_link(out.join(name), &disk)
                && back.kind() != std::io::ErrorKind::AlreadyExists
            {
                bail!("{e:#}; putting {} back: {back}", disk.display());
            }
        }
        return Err(e);
    }
    // Too late to put the disks back: the bundle boots.
    if let Err(e) = uefi::sync_dir(out) {
        eprintln!("virtkit: warning: a power cut may undo the snapshot's last step: {e:#}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testtmp::Scratch;

    /// A UEFI variable store of bytes `b`.
    fn vars(b: u8) -> Vec<u8> {
        vec![b; uefi::UEFI_VARS_LEN as usize]
    }

    /// A run of a one-disk bundle, in `run`, with the bundle in `source`.
    fn run_of(dir: &Scratch, manifest: &str) -> VmEntry {
        let (work, source) = (dir.join("run"), dir.join("source"));
        for made in [&work, &source] {
            std::fs::create_dir(made).unwrap();
        }
        std::fs::write(source.join(uefi::MANIFEST), manifest).unwrap();
        for file in ["disk0.qcow2", uefi::SYSTEM_UUID] {
            std::fs::write(work.join(file), file).unwrap();
        }
        std::fs::write(work.join(uefi::UEFI_VARS), vars(1)).unwrap();
        let mut entry = crate::vms::testutil::entry(work, None);
        entry.bundle = Some(source);
        entry
    }

    const UEFI: &str = r#"{"firmware": "uefi", "cpus": 2, "mem": "4G", "disks": ["d.qcow2"],
        "agent": "vk-agent", "balloon": true, "snapshot": {"addr": null}}"#;

    #[test]
    fn a_clean_stop_leaves_a_bundle_of_the_disks() {
        let dir = Scratch::dir("capture");
        let entry = run_of(&dir, UEFI);
        let record = serde_json::json!({
            "version": 1, "key": "a".repeat(64), "shell": [], "linux": true,
            "env": [["SITE", "lab"]], "workdir": "/srv", "provision": "/setup.sh",
        });
        let source = entry.bundle.as_ref().unwrap();
        std::fs::write(source.join("layer.json"), record.to_string()).unwrap();
        let out = dir.join("new/out");
        capture_with(&entry, &out, || {
            // The guest changes a variable as it goes down.
            std::fs::write(entry.state_dir.join(uefi::UEFI_VARS), vars(2))?;
            answer(&entry.state_dir, &Bundle::open(source)?, 3, "6G", Ok(()));
            Ok(())
        })
        .unwrap();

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
        let store = manifest.uefi_vars.as_ref().unwrap();
        assert!(std::fs::read(out.join(store)).unwrap() == vars(2));
        let provisioning = crate::bundle::build::provisioning(&out).unwrap();
        assert_eq!(provisioning.provision.as_deref(), Some("/setup.sh"));
        assert!(!out.join(PENDING).exists());
        // The next run in the directory starts from the source bundle, as another machine.
        for gone in ["disk0.qcow2", uefi::UEFI_VARS, uefi::SYSTEM_UUID, REQUEST] {
            assert!(!entry.state_dir.join(gone).exists(), "{gone}");
        }
    }

    #[test]
    fn a_captured_bundle_finds_the_cd_images_of_its_source() {
        let dir = Scratch::dir("capture-cdroms");
        let manifest = r#"{"firmware": "uefi", "disks": ["d.qcow2"],
            "cdroms": ["in.iso", "/isos/out.iso"], "boot": "cdrom"}"#;
        let entry = run_of(&dir, manifest);
        let source = entry.bundle.as_ref().unwrap();
        let running = Bundle::open(source).unwrap();
        // The capture keeps the ISO paths and boot setting the VM started with.
        let edited = r#"{"firmware": "uefi", "disks": ["d.qcow2"], "cdroms": ["other.iso"]}"#;
        std::fs::write(source.join(uefi::MANIFEST), edited).unwrap();
        let out = dir.join("out");
        capture_with(&entry, &out, || {
            answer(&entry.state_dir, &running, 2, "4G", Ok(()));
            Ok(())
        })
        .unwrap();
        let captured = Bundle::open(&out).unwrap();
        assert_eq!(
            captured.manifest.cdroms,
            [
                Bundle::open(source).unwrap().dir.join("in.iso"),
                "/isos/out.iso".into()
            ]
        );
        assert_eq!(captured.manifest.boot, uefi::Boot::Cdrom);
    }

    /// Each case captures its own run: another test's child may keep a snapshot's lock for a while.
    #[test]
    fn no_bundle_is_left_without_a_clean_stop() {
        type Change = fn(&Path) -> std::io::Result<()>;
        let none: Change = |_| Ok(());
        // How the guest went down, unless its run does not answer; what changes in `out` before
        // the run looks at it and after.
        let killed = Some(Err(anyhow::anyhow!("the guest was ended")));
        let manifest_dir: Change = |out| std::fs::create_dir(out.join(uefi::MANIFEST));
        let no_manifest_dir: Change = |out| std::fs::remove_dir(out.join(uefi::MANIFEST));
        let pending_dir: Change = |out| {
            std::fs::remove_file(out.join(PENDING))?;
            std::fs::create_dir(out.join(PENDING))
        };
        let no_disk: Change = |out| std::fs::remove_file(out.join("disk0.qcow2"));
        let cases = [
            ("the guest was ended", killed, none, none),
            ("did not say why", None, none, none),
            (
                "not captured: writing",
                Some(Ok(())),
                manifest_dir,
                no_manifest_dir,
            ),
            (PENDING, Some(Ok(())), pending_dir, none),
            (
                "does not hold the VM's disk0.qcow2",
                Some(Ok(())),
                no_disk,
                none,
            ),
        ];
        for (n, (want, off, before, after)) in cases.into_iter().enumerate() {
            let dir = Scratch::dir(format!("capture-refused-{n}"));
            let entry = run_of(&dir, UEFI);
            let (work, out) = (&entry.state_dir, dir.join("out"));
            let got = capture_with(&entry, &out, || {
                before(&out)?;
                if let Some(off) = off {
                    let bundle = Bundle::open(entry.bundle.as_deref().unwrap())?;
                    answer(work, &bundle, 3, "6G", off);
                }
                Ok(after(&out)?)
            });
            let e = format!("{:#}", got.unwrap_err());
            assert!(e.contains(want), "{e}");
            assert!(e.contains(&format!("still in {}", work.display())), "{e}");
            assert!(!out.exists(), "{want}");
            for kept in ["disk0.qcow2", uefi::UEFI_VARS, uefi::SYSTEM_UUID] {
                assert!(work.join(kept).exists(), "{want}: {kept}");
            }
            assert!(!work.join(REQUEST).exists(), "{want}");
        }
    }

    /// A run without `--state-dir` removes its directory as it ends: `out` then has the only
    /// links to the disks, which its pending manifest boots.
    #[test]
    fn a_refusal_keeps_disks_the_run_directory_no_longer_has() {
        let dir = Scratch::dir("capture-gone");
        let entry = run_of(&dir, UEFI);
        let out = dir.join("out");
        let e = capture_with(&entry, &out, || {
            let bundle = Bundle::open(entry.bundle.as_deref().unwrap())?;
            let off = Err(anyhow::anyhow!("ended"));
            answer(&entry.state_dir, &bundle, 3, "6G", off);
            std::fs::remove_dir_all(&entry.state_dir)?;
            Ok(())
        })
        .unwrap_err();
        let e = format!("{e:#}");
        assert!(
            e.contains("not captured: ended; ") && e.contains(PENDING),
            "{e}"
        );
        assert!(Bundle::open(&out).is_err());
        std::fs::rename(out.join(PENDING), out.join(uefi::MANIFEST)).unwrap();
        let kept = Bundle::open(&out).unwrap();
        assert_eq!(kept.disks().unwrap().len(), 1);
        assert!(kept.manifest.snapshot.is_none() && kept.manifest.uefi_vars.is_some());
    }

    /// Before the stop too: the guest may power off by itself once its disks are linked.
    #[test]
    fn only_links_the_run_directory_lacks_are_the_last() {
        let dir = Scratch::dir("capture-links");
        let (work, out, _) = two_disks(&dir);
        let disks = TWO.map(|disk| work.join(disk));
        assert!(!has_last_link(&disks, &out));
        // Not linked yet.
        std::fs::remove_file(out.join(TWO[1])).unwrap();
        assert!(!has_last_link(&disks, &out));
        std::fs::remove_dir_all(&work).unwrap();
        assert!(has_last_link(&disks, &out));
    }

    /// A run still stopping when `vk snapshot` gives up finds no request later. Its directory may
    /// go as it ends, so `out` stays.
    #[test]
    fn a_request_taken_back_is_not_answered() {
        let dir = Scratch::dir("capture-late");
        let entry = run_of(&dir, UEFI);
        let out = dir.join("out");
        let e = capture_with(&entry, &out, || bail!("still stopping")).unwrap_err();
        let e = format!("{e:#}");
        assert!(
            e.contains("still stopping; ") && e.contains("is kept"),
            "{e}"
        );
        let bundle = Bundle::open(entry.bundle.as_deref().unwrap()).unwrap();
        answer(&entry.state_dir, &bundle, 3, "6G", Ok(()));
        assert!(!out.join(uefi::MANIFEST).exists());
        let disk = "disk0.qcow2";
        assert!(same_file(&entry.state_dir.join(disk), &out.join(disk)));
    }

    /// The run died between the unlinks and the rename: `out` has the last link to the disks.
    #[test]
    fn a_run_dead_while_handing_over_keeps_the_disks() {
        let dir = Scratch::dir("capture-died");
        let entry = run_of(&dir, UEFI);
        let out = dir.join("out");
        let got = capture_with(&entry, &out, || {
            for gone in [REQUEST, "disk0.qcow2"] {
                std::fs::remove_file(entry.state_dir.join(gone))?;
            }
            Ok(())
        });
        let e = format!("{:#}", got.unwrap_err());
        assert!(e.contains("is kept"), "{e}");
        assert_eq!(
            std::fs::read(out.join("disk0.qcow2")).unwrap(),
            b"disk0.qcow2"
        );
        assert!(!out.join(uefi::MANIFEST).exists());
    }

    /// The request of a `vk snapshot` killed before it stopped the run does not outlive it; one
    /// still waiting for the run holds the lock.
    #[test]
    fn a_request_nobody_waits_for_is_forgotten() {
        let dir = Scratch::dir("capture-abandoned");
        for (run, waiting) in [("dead", false), ("waiting", true)] {
            let work = dir.join(run);
            std::fs::create_dir(&work).unwrap();
            std::fs::write(work.join(REQUEST), "out").unwrap();
            let _lock = waiting.then(|| crate::snapshot::lock(&work).unwrap());
            drop_abandoned(&work);
            assert_eq!(work.join(REQUEST).exists(), waiting, "{run}");
        }
    }

    /// Two disks in a run directory and a bundle's, whose manifest is [`PENDING`].
    fn two_disks(dir: &Scratch) -> (PathBuf, PathBuf, Vec<String>) {
        let (work, out) = (dir.join("run"), dir.join("out"));
        for made in [&work, &out] {
            std::fs::create_dir(made).unwrap();
        }
        for disk in TWO {
            std::fs::write(work.join(disk), disk).unwrap();
            std::fs::hard_link(work.join(disk), out.join(disk)).unwrap();
        }
        std::fs::write(out.join(PENDING), UEFI).unwrap();
        (work, out, TWO.map(String::from).to_vec())
    }

    const TWO: [&str; 2] = ["disk0.qcow2", "disk1.qcow2"];

    /// `vm.json` appears once the run directory has none of the disks; when it cannot, they are
    /// all put back.
    #[test]
    fn a_bundle_that_boots_shares_no_disk_with_the_run() {
        let dir = Scratch::dir("capture-order");
        let (work, out, names) = two_disks(&dir);
        let e = hand_over(&work, &out, &names, |pending, manifest| {
            assert!(pending.exists() && !manifest.exists());
            assert!(TWO.iter().all(|disk| !work.join(disk).exists()));
            Err(std::io::Error::other("full"))
        })
        .unwrap_err();
        assert!(format!("{e:#}").contains("full"), "{e:#}");
        for disk in TWO {
            assert!(same_file(&work.join(disk), &out.join(disk)), "{disk}");
        }
        assert!(!out.join(uefi::MANIFEST).exists());
    }

    /// A disk that cannot leave the run directory: those that did are put back.
    #[test]
    fn a_disk_that_stays_brings_the_others_back() {
        let dir = Scratch::dir("capture-stays");
        let (work, out, names) = two_disks(&dir);
        // A directory cannot be unlinked.
        std::fs::remove_file(work.join(TWO[1])).unwrap();
        std::fs::create_dir(work.join(TWO[1])).unwrap();
        let e = hand_over(&work, &out, &names, |_, _| panic!("published")).unwrap_err();
        assert!(format!("{e:#}").contains("removing"), "{e:#}");
        assert!(same_file(&work.join(TWO[0]), &out.join(TWO[0])));
    }

    /// The disks come back last to first: a put-back cut short leaves the first one missing.
    #[test]
    fn a_partial_put_back_has_the_last_disks() {
        let dir = Scratch::dir("capture-stuck");
        let (work, out, names) = two_disks(&dir);
        let e = hand_over(&work, &out, &names, |_, _| {
            std::fs::remove_file(out.join(TWO[0]))?;
            Err(std::io::Error::other("full"))
        })
        .unwrap_err();
        let e = format!("{e:#}");
        assert!(e.contains("full") && e.contains("putting"), "{e}");
        assert!(!work.join(TWO[0]).exists() && work.join(TWO[1]).exists());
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
