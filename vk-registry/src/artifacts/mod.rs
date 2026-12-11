//! Pipeline artifacts (`[artifacts]`) use a separate store with the image store's on-disk
//! format and garbage collector. Only `/artifacts/` serves its contents.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::{GcReport, Store, StoredFrames};

/// `[artifacts]`: where the store lives and how much of its filesystem it may take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactsSpec {
    pub root: PathBuf,
    /// The most bytes the store's blobs may take on disk; an upload past it is refused.
    pub cap: u64,
}

/// What the cap is charged with: bytes allocated on disk, blobs only.
struct Usage {
    /// As the last count found them.
    used: u64,
}

/// The artifact store a registry serves.
pub struct Artifacts {
    store: Store,
    cap: u64,
    usage: Mutex<Usage>,
}

impl Artifacts {
    /// Open or create the artifact store. Its root must be disjoint from the image store's.
    pub fn open(spec: &ArtifactsSpec, image_root: &Path) -> Result<Self> {
        check_roots(image_root, &spec.root)?;
        let store = Store::new(spec.root.clone())?.with_stored_frames(StoredFrames::Served);
        // Again, now that the root exists to be resolved.
        check_roots(image_root, &spec.root)?;
        let artifacts = Artifacts {
            store,
            cap: spec.cap,
            usage: Mutex::new(Usage { used: 0 }),
        };
        artifacts.recount()?;
        Ok(artifacts)
    }

    pub fn root(&self) -> &Path {
        &self.store.root
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Bytes the store's blobs take on disk, as last counted.
    pub fn used(&self) -> u64 {
        self.usage().used
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Collect the store as the image store's gc does, with no prefix window: every artifact
    /// tag carries `keep` or `expires`. Then count what is left.
    pub fn gc(&self, retention: Duration, grace: Duration, dry_run: bool) -> Result<GcReport> {
        let report = self.store.gc(retention, grace, dry_run)?;
        if !dry_run {
            self.recount()?;
        }
        Ok(report)
    }

    /// Count the bytes the store's blobs take, under the store lock exclusive.
    fn recount(&self) -> Result<()> {
        let _exclusive = self.store.lock_exclusive()?;
        let used = ["blobs/sha256", "blobs/zstd"]
            .iter()
            .flat_map(|sub| crate::dir_files(&self.store.root.join(sub)))
            .map(|p| crate::disk_bytes(&p))
            .sum();
        let mut u = self.usage();
        u.used = used;
        Ok(())
    }
}

/// Refuse an artifact root that is the image store's root, inside it, or holds it: as given,
/// with symlinks resolved along each existing prefix, and by device and inode to catch
/// bind mounts. Otherwise one store's gc could sweep the other's files. Only missing
/// paths may go unresolved.
pub(crate) fn check_roots(image_root: &Path, artifacts_root: &Path) -> Result<()> {
    let absolute = |p: &Path| std::path::absolute(p).with_context(|| p.display().to_string());
    let (image, artifacts) = (absolute(image_root)?, absolute(artifacts_root)?);
    check_apart(&image, &artifacts)?;
    let (image, artifacts) = (resolved(&image)?, resolved(&artifacts)?);
    check_apart(&image, &artifacts)?;
    let (image_ids, artifacts_ids) = (identities(&image)?, identities(&artifacts)?);
    let inside =
        |own: &[(u64, u64)], all: &[(u64, u64)]| own.first().is_some_and(|id| all.contains(id));
    if inside(&image_ids.0, &artifacts_ids.1) || inside(&artifacts_ids.0, &image_ids.1) {
        bail!(
            "[artifacts] root {} overlaps the image store at {}: they are one directory, or one \
             holds the other: give it a directory of its own",
            artifacts_root.display(),
            image_root.display()
        );
    }
    Ok(())
}

/// The absolute path `p` with its longest existing part resolved, symlinks included, and the
/// rest as given.
fn resolved(p: &Path) -> Result<PathBuf> {
    let mut rest = Vec::new();
    let mut at = p;
    loop {
        match std::fs::canonicalize(at) {
            Ok(mut real) => {
                real.extend(rest.iter().rev());
                return Ok(real);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (at.parent(), at.file_name()) else {
                    return Err(e).with_context(|| format!("resolving {}", p.display()));
                };
                rest.push(name.to_owned());
                at = parent;
            }
            Err(e) => return Err(e).with_context(|| format!("resolving {}", p.display())),
        }
    }
}

/// A file's filesystem identity: its device and inode.
type Identity = (u64, u64);

/// Return the identity of `p` if it exists, then the identities of all existing
/// paths from `p` up to the root, including `p` itself when present.
fn identities(p: &Path) -> Result<(Vec<Identity>, Vec<Identity>)> {
    use std::os::unix::fs::MetadataExt;
    let mut own = Vec::new();
    let mut all = Vec::new();
    for (i, up) in p.ancestors().enumerate() {
        match std::fs::metadata(up) {
            Ok(m) => {
                if i == 0 {
                    own.push((m.dev(), m.ino()));
                }
                all.push((m.dev(), m.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", up.display())),
        }
    }
    Ok((own, all))
}

fn check_apart(image: &Path, artifacts: &Path) -> Result<()> {
    if image.starts_with(artifacts) || artifacts.starts_with(image) {
        bail!(
            "[artifacts] root {} overlaps the image store at {}: give it a directory of its own",
            artifacts.display(),
            image.display()
        );
    }
    Ok(())
}

/// `vk-registry gc` on the artifact store at `root`, writing its summary to `out`.
pub fn gc_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: &Path,
    (retention, grace, dry_run): (Duration, Duration, bool),
) -> Result<()> {
    let Some(store) = Store::open(root)? else {
        writeln!(
            out,
            "{cmd}: gc {}: no artifact store here, nothing to collect",
            root.display()
        )?;
        return Ok(());
    };
    let r = store.gc(retention, grace, dry_run)?;
    writeln!(
        out,
        "{cmd}: gc {} (artifacts): {}",
        root.display(),
        r.dropped(dry_run)
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = crate::testtmp::root().join(format!("artifacts-{tag}"));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn the_artifact_store_has_a_directory_of_its_own() {
        let dir = tmp("apart");
        let image = dir.join("image");
        Store::new(image.clone()).unwrap();
        for bad in [image.clone(), image.join("artifacts"), dir.clone()] {
            let spec = ArtifactsSpec { root: bad, cap: 1 };
            let e = Artifacts::open(&spec, &image).err().expect("refused");
            assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        }
        // gc must catch overlap through a symlink even before the artifact root exists.
        std::os::unix::fs::symlink(&image, dir.join("alias")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("alias/inner"),
            cap: 1,
        };
        assert!(check_roots(&image, &dir.join("alias/not/yet")).is_err());
        assert!(check_roots(&dir.join("alias"), &image.join("x")).is_err());
        assert!(Artifacts::open(&spec, &image).is_err());
        assert!(!dir.join("alias/inner").exists());
        // Compare the alias without resolving it to simulate a bind mount:
        // distinct paths, same device and inode.
        let (image_ids, alias_ids) = (
            identities(&resolved(&image).unwrap()).unwrap(),
            identities(&dir.join("alias")).unwrap(),
        );
        assert_eq!(image_ids.0, alias_ids.0);
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 20,
        };
        let a = Artifacts::open(&spec, &image).unwrap();
        assert_eq!(a.root(), dir.join("artifacts"));
        assert_eq!(a.used(), 0);
    }

    #[test]
    fn gc_collects_the_artifact_store_on_its_own() {
        let dir = tmp("gc");
        let root = dir.join("artifacts");
        let mut out = Vec::new();
        let policy = (Duration::ZERO, Duration::ZERO, false);
        gc_to(&mut out, "vk-registry", &root, policy).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("no artifact store here"));
        assert!(!root.exists());
        let store = Store::new(root.clone()).unwrap();
        let unreferenced = store.put_blob(b"left behind").unwrap();
        out.clear();
        gc_to(&mut out, "vk-registry", &root, policy).unwrap();
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("(artifacts)"), "{out}");
        assert!(!store.has_blob(crate::digest_hex(&unreferenced).unwrap()));
    }
}
