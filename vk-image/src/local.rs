//! Local guest bundles on the host filesystem, backing the
//! `MICROVM_IMAGE: local/<name>` form (and the `local/default` default when
//! MICROVM_IMAGE is unset).
//!
//! Each `<[local] dir>/<name>/` is a baked bundle — a `runner.ext4`, a
//! `boot.kind` (`generic-disk`), and an optional `runner.ext4.json` config sidecar — built
//! with `vk build` or pulled into place. Nothing is fetched: this is the
//! on-disk counterpart of the registry/docker cached-dir path, resolved to a
//! `ResolvedImage` exactly the same way, booted on vk's embedded kernel.

use anyhow::{Context, Result, bail};

use std::path::Path;

use crate::config::Config;
use crate::image::{self, ResolvedImage};

/// Resolve a local bundle `<[local] dir>/<name>/` to a `ResolvedImage`. `name` is a
/// single safe path component (local bundles are never tagged or digested).
pub fn resolve(cfg: &Config, state_dir: &Path, name: &str) -> Result<ResolvedImage> {
    // a single safe path component: no separators, no tag/digest, no leading dot.
    if name.is_empty() || name.starts_with('.') || name.contains(['/', ':', '@']) {
        bail!(
            "invalid local image name {name:?} (want a single safe component; \
             local bundles are not tagged or digested)"
        );
    }
    let dir = cfg.local_dir_under(state_dir).join(name);
    if !dir.join("runner.ext4").is_file() {
        bail!(
            "local image {name:?} not found at {} — build it with vk build or pull it",
            dir.display()
        );
    }
    // One kept in a managed cache is evicted as the bases there are.
    let guard = image::acquire_use_lock_for(state_dir, &dir.join("runner.ext4"))?;
    let boot_kind = image::read_boot_kind(&dir).with_context(|| {
        format!("local image {name:?}: unsupported boot.kind (legacy systemd and unmarked bundles are retired) — rebuild with vk build")
    })?;
    crate::quiet::note!("virtkit: image local/{name} ({boot_kind:?})");
    Ok(image::resolved_from_dir(&dir, boot_kind, guard))
}
