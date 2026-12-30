//! A service of a CI job captured for its pipeline: what is published with its disk
//! ([`Capture`]), and the bundle another job starts it from. `vk-image`'s `pipeline` publishes
//! and resolves captures; the job's side is `vk-node`'s `guestcapture`.

use std::path::Path;

use anyhow::{Context, Result, bail};
use vk_ro_img::ChunkDirs;

use crate::bundle::build::{Layer, read_layer, write_bundle};
use crate::bundle::cache::Refs;

/// Published with the disk of a captured Linux service: its machine, and its image's shell,
/// `ENV`, `WORKDIR` and provisioning command. The firmware's variables are not captured: a
/// machine of the capture starts with fresh ones, as one of the image does.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    /// [`CAPTURE_VERSION`]
    version: u64,
    pub cpus: u32,
    pub mem: String,
    bios: bool,
    shell: Vec<String>,
    env: Vec<(String, String)>,
    workdir: Option<String>,
    provision: Option<String>,
}

/// The version of [`Capture`] this vk writes and reads.
const CAPTURE_VERSION: u64 = 1;

impl Capture {
    /// What to publish with a machine of the bundle `dir`, which had `cpus` and `mem`.
    pub fn of(dir: &Path, cpus: u32, mem: &str) -> Result<Capture> {
        let layer = read_layer(dir)?;
        if !layer.linux {
            bail!("only a Linux system installed from an ISO can be captured");
        }
        if layer.tpm {
            bail!("the VM has a TPM, whose secrets a second machine could not open");
        }
        if layer.secure_boot {
            bail!("a machine with Secure Boot cannot be captured");
        }
        Ok(Capture {
            version: CAPTURE_VERSION,
            cpus,
            mem: mem.to_string(),
            bios: layer.bios,
            shell: layer.shell,
            env: layer.env,
            workdir: layer.workdir,
            provision: layer.provision,
        })
    }

    /// Read and check what a registry returned with a disk: any job of the pipeline can write it.
    pub fn parse(meta: serde_json::Value) -> Result<Capture> {
        let version = &meta["version"];
        if version.as_u64() != Some(CAPTURE_VERSION) {
            bail!("a capture of version {version}, which this vk does not read");
        }
        let capture: Capture = serde_json::from_value(meta).context("reading the capture")?;
        let mib = crate::run::parse_mem_mib(&capture.mem).context("the capture's memory size")?;
        if capture.cpus == 0 || mib == 0 {
            bail!("a capture of a machine without vCPUs or memory");
        }
        Ok(capture)
    }

    /// Make `out` a bundle of this capture, the manifest `digest` of `name` in `rg`, its disk
    /// pulled into the Windows cache at `cache`. `dirs` as for
    /// [`crate::bundle::build::Options::chunk_dirs`].
    pub fn bundle(
        &self,
        rg: &crate::config::Registry,
        name: &str,
        digest: &str,
        cache: &Path,
        dirs: &ChunkDirs,
        out: &Path,
    ) -> Result<crate::bundle::cache::HeldEntries> {
        // Keyed by manifest digest, where a build's layer is keyed by its inputs: a capture
        // already in the cache is not pulled again.
        let key = crate::image::digest_hex(digest)?;
        let refs = Refs::with_dirs(dirs.clone());
        let dir = cache.join("layers").join(key);
        refs.reference(&dir)?;
        if !crate::bundle::cache::has(&dir, "complete")? {
            let chunks = crate::bundle::cache::hold_chunks(cache)?;
            let tmp = chunks.scratch(crate::bundle::cache::LAYERS, key)?;
            let pulled = (|| {
                let label = format!("capture {name}");
                let (_, from) =
                    crate::bundle::cache::pull_from(rg, name, digest, &label, &chunks, &tmp)?
                        .with_context(|| format!("{digest} is no longer in the registry"))?;
                crate::bundle::cache::write_new(tmp.dir(), "complete", 0o666, b"")?;
                chunks.publish(&tmp, from, &refs)
            })();
            if pulled.is_err() {
                tmp.remove();
            }
            pulled?;
        }
        let disk = crate::bundle::cache::layer_disk(&dir)?;
        refs.reference_chain(cache, &disk)?;
        let layer = Layer {
            disk,
            // As in the record of any captured machine's bundle: no build starts from it.
            key: String::new(),
            password: String::new(),
            shell: self.shell.clone(),
            env: self.env.clone(),
            workdir: self.workdir.clone(),
            provision: self.provision.clone(),
            secure_boot: false,
            tpm: false,
            bios: self.bios,
            nt5: false,
            linux: true,
            unsaved_env: Vec::new(),
            unmade_workdir: false,
            generalized: false,
            pending: None,
        };
        write_bundle(&layer, self.cpus, &self.mem, Default::default(), out)?;
        Ok(refs.into_held())
    }
}

/// Power off the compose service in the runtime directory `dir`, whose VMM is `child`, so that
/// its disks can be copied: an error unless the guest did it by itself and the host wrote all of
/// its disks. After an error the VM may still run, as when `given_up` comes first.
pub fn power_off_service(
    child: &mut std::process::Child,
    dir: &Path,
    given_up: impl Future<Output = ()>,
) -> Result<()> {
    let grace = crate::bundle::service::STOP_GRACE;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting a runtime to stop the guest")?;
    let off = rt.block_on(async {
        tokio::select! {
            off = crate::uefi::power_off(child, dir, grace) => Some(off),
            () = given_up => None,
        }
    });
    // Do not wait for a pending request to its agent.
    rt.shutdown_background();
    match off {
        Some(Some(_)) => crate::uefi::powered_off(child, &dir.join(crate::run::CONSOLE_LOG)),
        Some(None) => bail!(crate::uefi::still_up(grace)),
        None => bail!("the job is ending"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::bundle::build::provisioning;
    use crate::bundle::build::testutil::{layer_bundle, linux_layer};

    fn scratch(name: &str) -> PathBuf {
        let dir = crate::testtmp::root().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    /// Another host starts from the capture as it would from the image: its machine, its disk,
    /// its provisioning.
    #[test]
    fn a_capture_makes_the_same_bundle_on_another_host() {
        let dir = scratch("servicecapture");
        let bytes: Vec<u8> = (0..4u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let source = layer_bundle(&dir, linux_layer(), &bytes);
        let rg = crate::registry::testutil::served_store(&dir.join("store"));
        let capture = Capture::of(&source, 3, "6G").unwrap();
        let what = crate::registry::Pushed::Disk {
            disk: &source.join("disk.qcow2"),
            dirs: &ChunkDirs::default(),
            meta: &serde_json::to_value(&capture).unwrap(),
        };
        let digest =
            crate::registry::push_once_then_tag(&rg, what, "lab", "job-1", "current").unwrap();
        // Nothing of the first host is left to read.
        std::fs::remove_dir_all(&source).unwrap();
        std::fs::remove_file(dir.join("base.raw")).unwrap();

        let meta = crate::registry::fetch_bundle(&rg, "lab", &digest)
            .unwrap()
            .unwrap()
            .meta;
        let read = Capture::parse(meta.unwrap()).unwrap();
        assert_eq!(read, capture);
        let cache = dir.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        // The second time from the cache, whatever the registry has.
        for (n, rg) in [
            (1, &rg),
            (
                2,
                &crate::registry::testutil::served_store(&dir.join("none")),
            ),
        ] {
            let out = dir.join(format!("out{n}"));
            let held = read
                .bundle(rg, "lab", &digest, &cache, &ChunkDirs::default(), &out)
                .unwrap();
            assert_eq!(held.guards.len(), 1);
            let manifest = crate::uefi::Bundle::open(&out).unwrap().manifest;
            assert_eq!(
                (manifest.cpus, manifest.mem.as_deref()),
                (Some(3), Some("6G"))
            );
            assert_eq!(manifest.firmware, crate::uefi::Firmware::Bios);
            assert_eq!(manifest.agent, crate::uefi::Agent::VkAgent);
            let prov = provisioning(&out).unwrap();
            assert_eq!(prov.provision.as_deref(), Some("/setup.sh"));
            assert_eq!(prov.env, linux_layer().env);
            let mut got = vec![0u8; bytes.len()];
            crate::qcow2::Qcow2::open_held(&out.join("disk.qcow2"), &held.chunk_dirs)
                .unwrap()
                .read_at(0, &mut got)
                .unwrap();
            assert!(got == bytes);
            // Captured again, it is the same; its record names no layer to build on.
            assert_eq!(Capture::of(&out, 3, "6G").unwrap(), capture);
            assert_eq!(read_layer(&out).unwrap().key, "");
        }
        // A failed pull says why, and only a missing manifest reads as gone.
        for (status, why) in [
            (404, "is no longer in the registry"),
            (401, "Not authorized"),
            (500, "500"),
        ] {
            let (url, _) = crate::registry::testutil::serve_manifest_status(status);
            let rg = crate::config::Registry::for_share(
                url,
                true,
                None,
                String::new(),
                None,
                None,
                None,
            );
            let cache = dir.join(format!("cache-{status}"));
            std::fs::create_dir_all(&cache).unwrap();
            let out = dir.join("none-out");
            let e = read
                .bundle(&rg, "lab", &digest, &cache, &ChunkDirs::default(), &out)
                .err()
                .unwrap();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a Linux machine without a TPM or Secure Boot is captured, and a record read back from
    /// the registry is checked before it is used.
    #[test]
    fn a_capture_is_checked() {
        let dir = scratch("capture-checks");
        for (what, layer) in [
            (
                "Linux",
                Layer {
                    linux: false,
                    ..linux_layer()
                },
            ),
            (
                "TPM",
                Layer {
                    tpm: true,
                    bios: false,
                    ..linux_layer()
                },
            ),
            (
                "Secure Boot",
                Layer {
                    secure_boot: true,
                    bios: false,
                    ..linux_layer()
                },
            ),
        ] {
            let e = Capture::of(&layer_bundle(&dir, layer, b"x"), 2, "4G").unwrap_err();
            assert!(format!("{e:#}").contains(what), "{e:#}");
        }
        let good = Capture::of(&layer_bundle(&dir, linux_layer(), b"x"), 2, "4G").unwrap();
        let good = serde_json::to_value(good).unwrap();
        for (field, value) in [
            ("version", serde_json::json!(2)),
            ("cpus", serde_json::json!(0)),
            ("mem", serde_json::json!("much")),
            ("disks", serde_json::json!(["/etc/shadow"])),
        ] {
            let mut meta = good.clone();
            meta[field] = value;
            assert!(Capture::parse(meta).is_err(), "{field}");
        }
        assert!(Capture::parse(serde_json::Value::Null).is_err());
        Capture::parse(good).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A service's disk is copied after a clean power-off ([`crate::uefi::powered_off`]), never
    /// while its guest runs.
    #[test]
    fn a_service_is_captured_only_after_a_clean_power_off() {
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        let dir = crate::testtmp::Scratch::dir("capture-service");
        let dir: &Path = &dir;
        let off = |script: &str, log: &str| {
            std::fs::write(dir.join("console.vmm.log"), log).unwrap();
            let mut child = Command::new("sh").args(["-c", script]).spawn().unwrap();
            child.wait().unwrap();
            power_off_service(&mut child, dir, std::future::pending())
        };
        off("exit 0", "").unwrap();
        let lost = "[x ERROR devices::virtio::block] write failed: No space left on device";
        for (script, log, why) in [
            ("exit 0", lost, "failed disk requests"),
            // The last flush failed.
            ("exit 1", "", "did not power off cleanly"),
        ] {
            let e = off(script, log).unwrap_err();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        }

        // The job ends while the guest ignores its power button.
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo deaf; exec sleep 600"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut deaf = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut deaf)
            .unwrap();
        let given_up = power_off_service(&mut child, dir, std::future::ready(()));
        let still = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        let e = given_up.unwrap_err();
        assert!(format!("{e:#}").contains("the job is ending"), "{e:#}");
        assert!(still);
    }
}
