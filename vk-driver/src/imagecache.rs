//! `vk image-cache` lists and removes the base images cached by `vk build`. Builds store
//! each materialized `FROM` image as ext4 under a `base-…` tag in the `build-cache`
//! repository. Later builds can restore it without pulling the image again.
//!
//! Listing preserves tag retention. Remove by tag or digest-pinned reference using the
//! exact spelling from `FROM`. `alpine@sha256:…` and `docker.io/library/alpine@sha256:…`
//! have different tags. An unpinned `FROM alpine:3.20` uses neither.

use std::collections::BTreeSet;
use std::io::Write;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use vk_accounting::usage::fmt_bytes;
use vk_registry::{BUILD_CACHE_GENERATION, BUILD_CACHE_REPO, BuildCacheKind, BuildCacheTag, Store};

/// Keep unreferenced blobs this long after last use. No lock spans the gap between
/// a local build pushing a blob and publishing the manifest that references it.
const GRACE: Duration = Duration::from_secs(10 * 60);
/// Maximum wait for each store lock during garbage collection.
const STORE_WAIT: Duration = Duration::from_secs(60);

fn is_base_tag(tag: &str) -> bool {
    BuildCacheTag::parse(tag).is_some_and(|t| t.kind == BuildCacheKind::Base)
}

/// Report disk usage and last use per base tag and map each `IMAGE@sha256:…` to its tag.
/// Bypass tag resolution so listing doesn't refresh last-use times.
pub(crate) fn list(store: Option<&Store>, images: &[String]) -> Result<serde_json::Value> {
    let keyed = images
        .iter()
        .map(|i| Ok((i, crate::build::pinned_base_key(i)?)))
        .collect::<Result<Vec<_>>>()?;
    let tags: Vec<String> = store
        .map(|s| s.list_tags(BUILD_CACHE_REPO))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| is_base_tag(t))
        .collect();
    let (sizes, total) = match store {
        Some(s) => s.repo_size_report(BUILD_CACHE_REPO, &tags),
        None => (Vec::new(), 0),
    };
    let mut cached = BTreeSet::new();
    let mut entries = Vec::new();
    for (tag, bytes) in tags.iter().zip(sizes) {
        // Skip tags removed since listing or whose target or mtime we can't read.
        let Some((_, used)) = store.and_then(|s| s.tag_target(BUILD_CACHE_REPO, tag)) else {
            continue;
        };
        let generation = BuildCacheTag::parse(tag).and_then(|t| t.generation);
        cached.insert(tag.as_str());
        entries.push(serde_json::json!({
            "tag": tag,
            "current": generation == Some(BUILD_CACHE_GENERATION),
            "bytes": bytes,
            "last_used": used.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()),
        }));
    }
    let refs: Vec<_> = keyed
        .iter()
        .map(|(image, tag)| {
            serde_json::json!({
                "image": image,
                "tag": tag,
                "cached": cached.contains(tag.as_str()),
            })
        })
        .collect();
    Ok(serde_json::json!({ "bytes": total, "images": entries, "refs": refs }))
}

/// Print one line per tag, then one per requested image from [`list`].
pub(crate) fn print_list(out: &mut impl Write, report: &serde_json::Value) -> Result<()> {
    let rows = |k: &str| report[k].as_array().into_iter().flatten();
    for e in rows("images") {
        let bytes = e["bytes"].as_u64().map_or_else(|| "?".into(), fmt_bytes);
        let stale = if e["current"] == true {
            ""
        } else {
            "  (stale)"
        };
        writeln!(
            out,
            "{}  {bytes}{stale}",
            e["tag"].as_str().unwrap_or_default()
        )?;
    }
    for r in rows("refs") {
        let state = if r["cached"] == true {
            "cached"
        } else {
            "not cached"
        };
        writeln!(
            out,
            "{} -> {}  {state}",
            r["image"].as_str().unwrap_or_default(),
            r["tag"].as_str().unwrap_or_default()
        )?;
    }
    Ok(())
}

/// Accept a base tag or derive one from `IMAGE@sha256:…`. Reject other build cache tags.
fn base_tag(name: &str) -> Result<String> {
    if let Some(tag) = BuildCacheTag::parse(name) {
        if tag.kind != BuildCacheKind::Base {
            bail!("{name} is not a base image's tag");
        }
        return Ok(name.to_string());
    }
    crate::build::pinned_base_key(name)
        .with_context(|| format!("{name} is neither a base-… tag nor IMAGE@sha256:…"))
}

#[derive(Debug, Default)]
pub(crate) struct Removed {
    pub tags: Vec<String>,
    /// Requested tags missing from the store.
    pub absent: Vec<String>,
    pub blobs_freed: usize,
    pub bytes_freed: u64,
    /// GC left work for a later pass.
    pub incomplete: bool,
}

/// Validate all names with [`base_tag`] before deleting any tags. If a tag deletion
/// fails, the error lists any tags already removed.
///
/// Run GC only after deleting at least one tag. The build-cache pass expires no tags
/// by age and preserves blobs referenced by other tags or repositories, as well as
/// blobs used within [`GRACE`].
pub(crate) fn remove(store: Option<&Store>, names: &[String]) -> Result<Removed> {
    let tags: BTreeSet<String> = names.iter().map(|n| base_tag(n)).collect::<Result<_>>()?;
    let mut removed = Removed::default();
    let Some(store) = store else {
        removed.absent = tags.into_iter().collect();
        return Ok(removed);
    };
    for tag in tags {
        let deleted = store.delete_tag(BUILD_CACHE_REPO, &tag).with_context(|| {
            match removed.tags.is_empty() {
                true => "removing cached base images".to_string(),
                false => format!("after removing {}", removed.tags.join(", ")),
            }
        })?;
        match deleted {
            true => removed.tags.push(tag),
            false => removed.absent.push(tag),
        }
    }
    if removed.tags.is_empty() {
        return Ok(removed);
    }
    let policy = vk_registry::GcPolicy {
        retention: None,
        repository: Some(BUILD_CACHE_REPO.to_string()),
        wait: vk_registry::Wait::Within(STORE_WAIT),
        ..vk_registry::GcPolicy::new(Duration::ZERO, GRACE, false)
    };
    match store.gc_with(&policy)? {
        vk_registry::GcOutcome::Done(r) => {
            removed.blobs_freed = r.blobs_dropped;
            removed.bytes_freed = r.bytes_freed;
            removed.incomplete = r.incomplete;
        }
        vk_registry::GcOutcome::Busy => removed.incomplete = true,
    }
    Ok(removed)
}

impl Removed {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "removed": self.tags,
            "absent": self.absent,
            "blobs_freed": self.blobs_freed,
            "bytes_freed": self.bytes_freed,
            "incomplete": self.incomplete,
        })
    }

    pub(crate) fn print(&self, out: &mut impl Write) -> Result<()> {
        for t in &self.tags {
            writeln!(out, "removed {t}")?;
        }
        for t in &self.absent {
            writeln!(out, "not cached: {t}")?;
        }
        writeln!(
            out,
            "freed {} ({} blobs)",
            fmt_bytes(self.bytes_freed),
            self.blobs_freed
        )?;
        if self.incomplete {
            writeln!(out, "the store was busy: a later gc reclaims the rest")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMAGE: &str =
        "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc";

    /// Store a single-layer manifest under `tag` in the build cache.
    fn put(store: &Store, tag: &str, layer: &[u8]) -> String {
        let blob = store.put_blob(layer).unwrap();
        let config = store.put_blob(b"{}").unwrap();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config, "size": 2},
            "layers": [{"mediaType": "application/octet-stream",
                        "digest": blob, "size": layer.len()}],
        }))
        .unwrap();
        store
            .put_manifest(
                BUILD_CACHE_REPO,
                tag,
                "application/vnd.oci.image.manifest.v1+json",
                &manifest,
            )
            .unwrap();
        blob
    }

    fn tag_path(root: &std::path::Path, tag: &str) -> std::path::PathBuf {
        root.join("repos")
            .join(BUILD_CACHE_REPO)
            .join("tags")
            .join(tag)
    }

    fn set_mtime(path: &std::path::Path, secs: u64) {
        std::fs::File::open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    /// Listing reports only base tags, their sizes and last use, and image-to-tag
    /// mappings without changing tag mtimes.
    #[test]
    fn list_reports_base_tags_without_renewing_them() {
        let tmp = crate::testutil::scratch("image-cache-list");
        let root = tmp.0.join("store");
        let store = Store::new(root.clone()).unwrap();
        let pinned = crate::build::pinned_base_key(IMAGE).unwrap();
        let old = format!("base-g1-{}", "a".repeat(64));
        let snap = format!("snap-g{BUILD_CACHE_GENERATION}-{}", "b".repeat(64));
        put(&store, &pinned, b"pinned layer");
        put(&store, &old, b"old layer");
        put(&store, &snap, b"snap layer");
        for t in [&pinned, &old] {
            set_mtime(&tag_path(&root, t), 1_000_000);
        }

        let other =
            "busybox@sha256:0000000000000000000000000000000000000000000000000000000000000001";
        let report = list(Some(&store), &[IMAGE.into(), other.into()]).unwrap();
        let images = report["images"].as_array().unwrap();
        let tags: Vec<_> = images.iter().map(|e| e["tag"].as_str().unwrap()).collect();
        let mut want = vec![pinned.as_str(), old.as_str()];
        want.sort();
        assert_eq!(tags, want);
        for e in images {
            assert_eq!(e["last_used"], 1_000_000);
            assert!(e["bytes"].as_u64().unwrap() > 0);
            assert_eq!(e["current"], e["tag"] == pinned.as_str());
        }
        assert!(report["bytes"].as_u64().unwrap() > 0);
        assert_eq!(report["refs"][0]["tag"], pinned.as_str());
        assert_eq!(report["refs"][0]["cached"], true);
        assert_eq!(report["refs"][1]["cached"], false);
        for t in [&pinned, &old] {
            let m = std::fs::metadata(tag_path(&root, t)).unwrap().modified();
            assert_eq!(m.unwrap(), UNIX_EPOCH + Duration::from_secs(1_000_000));
        }

        assert!(list(Some(&store), &["alpine:3.20".into()]).is_err());
        let none = list(None, &[IMAGE.into()]).unwrap();
        assert_eq!(none["images"].as_array().unwrap().len(), 0);
        assert_eq!(none["refs"][0]["cached"], false);
    }

    /// Removal by image or tag reclaims unshared blobs past the grace period and keeps
    /// shared blobs. A non-base tag must invalidate the whole request.
    #[test]
    fn remove_drops_base_tags_and_reclaims_their_blobs() {
        let tmp = crate::testutil::scratch("image-cache-remove");
        let root = tmp.0.join("store");
        let store = Store::new(root.clone()).unwrap();
        let pinned = crate::build::pinned_base_key(IMAGE).unwrap();
        let other = format!("base-g{BUILD_CACHE_GENERATION}-{}", "c".repeat(64));
        let snap = format!("snap-g{BUILD_CACHE_GENERATION}-{}", "d".repeat(64));
        let gone = vk_registry::shard_path(
            &root.join("blobs/sha256"),
            put(&store, &pinned, b"only the pinned base").trim_start_matches("sha256:"),
        );
        put(&store, &other, b"the other base");
        put(&store, &snap, b"a snapshot");
        // Simulate a base pulled before the grace window.
        let past = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 2 * GRACE.as_secs();
        for shard in std::fs::read_dir(root.join("blobs/sha256")).unwrap() {
            for e in std::fs::read_dir(shard.unwrap().path()).unwrap() {
                set_mtime(&e.unwrap().path(), past);
            }
        }

        assert!(remove(Some(&store), std::slice::from_ref(&snap)).is_err());
        assert!(remove(Some(&store), &[other.clone(), "alpine:3.20".into()]).is_err());
        assert!(
            tag_path(&root, &other).exists(),
            "a refused removal removes nothing"
        );

        let r = remove(Some(&store), &[IMAGE.into()]).unwrap();
        assert_eq!(r.tags, std::slice::from_ref(&pinned));
        assert!(r.absent.is_empty());
        assert!(r.blobs_freed > 0 && r.bytes_freed > 0, "{r:?}");
        assert!(!tag_path(&root, &pinned).exists());
        assert!(!gone.exists(), "the removed base's own layer is reclaimed");
        assert!(tag_path(&root, &other).exists() && tag_path(&root, &snap).exists());
        let left = list(Some(&store), &[]).unwrap();
        assert_eq!(left["images"].as_array().unwrap().len(), 1);

        let again = remove(Some(&store), &[pinned.clone(), other.clone()]).unwrap();
        assert_eq!(again.tags, [other]);
        assert_eq!(again.absent, [pinned]);
        assert!(remove(None, &[IMAGE.into()]).unwrap().tags.is_empty());

        // With no tags removed, even an orphan past the grace period survives.
        let orphan = vk_registry::shard_path(
            &root.join("blobs/sha256"),
            store
                .put_blob(b"an orphan")
                .unwrap()
                .trim_start_matches("sha256:"),
        );
        set_mtime(&orphan, past);
        let none = remove(Some(&store), &[IMAGE.into()]).unwrap();
        assert!(none.tags.is_empty() && none.blobs_freed == 0, "{none:?}");
        assert!(orphan.exists());
    }

    #[test]
    fn print_list_writes_a_line_per_tag_and_per_image() {
        let report = serde_json::json!({
            "bytes": 2048,
            "images": [
                {"tag": "base-g7-a", "current": true, "bytes": 2048, "last_used": 1},
                {"tag": "base-g1-b", "current": false, "bytes": null, "last_used": 1},
            ],
            "refs": [{"image": IMAGE, "tag": "base-g7-a", "cached": true}],
        });
        let mut out = Vec::new();
        print_list(&mut out, &report).unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].starts_with("base-g7-a  ") && !lines[0].contains("stale"));
        assert_eq!(lines[1], "base-g1-b  ?  (stale)");
        assert_eq!(lines[2], format!("{IMAGE} -> base-g7-a  cached"));
        let mut out = Vec::new();
        print_list(&mut out, &serde_json::json!({})).unwrap();
        assert!(out.is_empty());
    }
}
