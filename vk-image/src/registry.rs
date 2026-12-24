//! Native OCI bundle registry with content-defined chunk deduplication, backing the
//! `MICROVM_IMAGE: virtkit/<name>[:tag|@sha256:…]` form.
//!
//! A guest bundle (a `runner.ext4`, a `boot.kind`, and OPTIONALLY a `vmlinuz` +
//! `initrd.img`) is pushed/pulled to/from an OCI registry directly — no `oras`,
//! no docker. `runner.ext4` is split with content-defined chunking (FastCDC) and
//! each chunk is zstd-compressed and stored as its own blob, keyed by the sha256
//! of the COMPRESSED bytes. Identical raw chunks compress to identical bytes (a
//! fixed zstd level), so two bundles that share data share blobs: a `blob_exists`
//! check skips re-uploading them, and on pull a content-addressed local chunk
//! cache skips re-downloading them.
//!
//! Reassembly is sparse: chunks carry their offset (and length) as annotations, the
//! rootfs is created at its full size, each chunk is decompressed and written at its
//! offset, and an all-zero chunk is skipped so its region stays a hole — the ext4
//! sparse file is never densified.
//!
//! Same caching model as the `docker/` path: digest-keyed bundle dir under
//! `state_dir`, the abstract-socket pull lock + mtime GC shared via image.rs, and
//! a `ResolvedImage` returned from the cached dir keyed on `boot.kind`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use oci_client::Reference as OciReference;
use oci_client::RegistryOperation;
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::errors::{OciDistributionError, OciEnvelope, OciErrorCode};
use oci_client::manifest::{OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciImageManifest, OciManifest};
use oci_client::secrets::RegistryAuth;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vk_fs::{Dir, Held, Named, Open};

use crate::blockrt::block_on;
use crate::config::{Config, Registry};
use crate::image::{self, Reference, ResolvedImage};
use crate::qcow2::ChunkDirs;
// The content-addressed store lives in the standalone vk-registry crate; the client
// uses the store's zstd pools, transparent-zstd capability header and sized encoder.
// Repeated pushes of the same chunk need identical frame bytes to deduplicate.
use vk_registry::{TRANSPARENT_ZSTD_HEADER, zstd_chunk_frame, zstd_with_size};
// The `.vk_ro_img` manifest format and the chunk sizes live in vk-disk, which reads the
// manifests back; the rest of vk-driver reaches them through here.
use vk_disk::vk_ro_img::{CDC_AVG, CDC_MIN};
pub use vk_disk::vk_ro_img::{
    CDC_MAX, LazyChunk, VK_RO_IMG_CODEC_RAW, VK_RO_IMG_CODEC_ZSTD, VK_RO_IMG_EXT,
    VK_RO_IMG_LAYOUT_STORE_ROOT, chunk_workers, vk_ro_img, write_vk_ro_img,
};
#[cfg(test)]
use vk_disk::vk_ro_img::{VK_RO_IMG_LAYOUT_FLAT, VK_RO_IMG_MAGIC};

mod chunkcache;
mod chunks;
pub use chunkcache::{ChunkCache, ChunkFile};
use chunks::{ChunkGet, ChunkPool, ChunkTransport};

/// Maximum number of in-flight chunk operations per registry restore.
const RESTORE_CONCURRENCY: usize = 16;

// Media types for the bundle artifact.
const ARTIFACT_TYPE: &str = "application/vnd.wallix.microvm.bundle";
const CONFIG_MEDIA_TYPE: &str = "application/vnd.wallix.microvm.bundle.config.v1+json";
// Compressed-digest chunk: the blob IS the zstd bytes, digest over them (any OCI
// registry stores it compactly). `transparent_zstd` mode instead uses the raw
// chunk: digest over the *uncompressed* bytes, the registry stores them zstd.
const CHUNK_MEDIA_TYPE: &str = "application/vnd.wallix.microvm.ext4.chunk.zstd";
const CHUNK_MEDIA_TYPE_RAW: &str = "application/vnd.wallix.microvm.ext4.chunk";
const KERNEL_MEDIA_TYPE: &str = "application/vnd.wallix.microvm.kernel";
const INITRD_MEDIA_TYPE: &str = "application/vnd.wallix.microvm.initrd";
// Give new encodings a `.<suffix>` on `CHUNK_MEDIA_TYPE_RAW` so this reader rejects them.

// Descriptor annotation keys carrying the placement of a chunk inside runner.ext4.
const ANN_OFFSET: &str = "vnd.wallix.microvm.chunk.offset";
const ANN_LENGTH: &str = "vnd.wallix.microvm.chunk.length";

/// Parse `"sha256:<hex>"` into raw digest bytes for a `.vk_ro_img` chunk record.
fn digest_bytes(digest: &str) -> Result<[u8; 32]> {
    let hex = image::digest_hex(digest)?;
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("bad digest {digest}"))?;
    }
    Ok(out)
}

/// Refuse `manifest` unless every descriptor it names (config, layers, subject) carries a
/// digest [`image::digest_hex`] accepts, before any of them is fetched, looked up in a cache,
/// leased or recorded. A bundle with one that does not is refused whole, naming it, rather
/// than pulled without it.
fn check_descriptors(manifest: &OciImageManifest) -> Result<()> {
    let config = std::iter::once(("config".to_string(), &manifest.config));
    let layers = (manifest.layers.iter().enumerate()).map(|(i, l)| (format!("layer {i}"), l));
    let subject = manifest.subject.iter().map(|s| ("subject".to_string(), s));
    for (what, d) in config.chain(layers).chain(subject) {
        image::digest_hex(&d.digest)
            .with_context(|| format!("the manifest's {what} ({})", d.media_type))?;
    }
    Ok(())
}

/// Returns false for kernel, initrd and other non-chunk layers. An unknown
/// dot-suffixed chunk type is an error because skipping it would leave a hole
/// in the restored disk.
fn is_chunk(layer: &OciDescriptor) -> Result<bool> {
    let media = layer.media_type.as_str();
    if matches!(media, CHUNK_MEDIA_TYPE | CHUNK_MEDIA_TYPE_RAW) {
        return Ok(true);
    }
    let unknown =
        (media.strip_prefix(CHUNK_MEDIA_TYPE_RAW)).is_some_and(|rest| rest.starts_with('.'));
    if unknown {
        bail!(
            "chunk {} has media type {media}, which this vk cannot read; upgrade vk",
            layer.digest
        );
    }
    Ok(false)
}

/// Select disk chunks in manifest order.
fn chunk_layers(layers: Vec<OciDescriptor>) -> Result<Vec<OciDescriptor>> {
    let mut chunks = Vec::with_capacity(layers.len());
    for layer in layers {
        if is_chunk(&layer)? {
            chunks.push(layer);
        }
    }
    Ok(chunks)
}

/// The config blob (`CONFIG_MEDIA_TYPE`): just enough to reassemble the bundle and
/// pick a boot path without re-reading every layer's annotations.
#[derive(Serialize, Deserialize)]
struct BundleConfig {
    /// Uncompressed size of runner.ext4 (the file is created at this size, chunks
    /// written at their offsets, the rest left as holes).
    total_size: u64,
    chunk_count: usize,
    /// The supported boot kind: generic-disk.
    boot_kind: String,
    compression: String,
    has_kernel: bool,
    has_initrd: bool,
    /// The image's runtime config (Env/User/Workdir/Cmd) — what a `vk build` writes as
    /// the `<out>.json` sidecar. Carried so the guest boots as the image intends (e.g.
    /// drops to its `User`); the rootfs itself stays byte-clean (config applied at boot,
    /// not baked). Absent for older bundles.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "vk_core::runcfg::RunConfig::image_field"
    )]
    run_config: Option<vk_core::runcfg::RunConfig>,
    /// What the disk was pushed with: a build-cache layer's administrator password and Windows
    /// licensing (`bundle::build`), or the record of a service captured in a job's pipeline, which
    /// tells it from a built image. Absent elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    meta: Option<serde_json::Value>,
}

/// The bundle config a bundle-dir push records, HTTP and local alike: the boot flavour
/// from the `boot.kind` marker, plus the `runner.ext4.json` run-config sidecar when the
/// bundle carries one. `has_kernel`/`has_initrd` come from the caller so the config
/// always matches the layers it actually pushed.
fn bundle_config_from_dir(
    dir: &Path,
    total_size: u64,
    chunk_count: usize,
    has_kernel: bool,
    has_initrd: bool,
) -> Result<BundleConfig> {
    let boot_kind = image::read_boot_kind(dir).with_context(|| {
        format!(
            "bundle {}: unsupported boot.kind (legacy systemd and unmarked bundles are retired) — rebuild with vk build and re-push",
            dir.display()
        )
    })?;
    // The image's runtime config, if the bundle dir carries the `runner.ext4.json` sidecar
    // a `vk build` writes next to its ext4. Carried in the manifest so the guest applies it
    // at boot without baking anything into the (byte-clean, dedup-friendly) rootfs.
    // An absent sidecar is an image with no run config; a present one that does not read
    // or parse is corruption — refuse rather than publish an image that silently boots
    // without its Env/User.
    let sidecar = dir.join("runner.ext4.json");
    let run_config = match std::fs::read(&sidecar) {
        Ok(bytes) => Some(
            vk_core::runcfg::RunConfig::from_image(&bytes)
                .with_context(|| format!("parsing {} — rebuild the bundle", sidecar.display()))?,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e)
                .with_context(|| format!("reading {} — rebuild the bundle", sidecar.display()));
        }
    };
    Ok(BundleConfig {
        total_size,
        chunk_count,
        boot_kind: image::boot_kind_tag(boot_kind).to_string(),
        compression: "zstd".to_string(),
        has_kernel,
        has_initrd,
        run_config,
        meta: None,
    })
}

/// Push a local bundle dir to `<registry.repo>/<name>:<tag>`. Returns the manifest
/// digest. `image_ref` must be a tag (a registry push needs a writable tag).
pub fn push(cfg: &Config, dir: &Path, image_ref: &str) -> Result<String> {
    let rg = cfg
        .registry
        .as_ref()
        .context("`registry push` needs a [registry] section in the config")?;
    let (name, reference) = image::parse_ref(image_ref)?;
    let tag = match reference {
        Reference::Tag(t) => t,
        Reference::Digest(_) => {
            bail!("`registry push` needs a :tag, not an @digest ({image_ref:?})")
        }
    };
    // A path repo is the in-process store, which speaks no HTTP and has no OCI reference
    // to resolve — the same dispatch `push_ext4` makes. Without it a `[registry] repo` set
    // to a store directory fails in `make_ref`, since a leading `/` is not a registry host.
    if let Some(root) = rg.local_root() {
        return local::push_bundle(&root, dir, &name, &tag);
    }
    block_on(with_upload_retry("push", |force| {
        push_async(rg, dir, &name, &tag, force)
    }))
}

/// Pull+cache a registry bundle for a job, returning a `ResolvedImage` exactly like
/// `dockerimg::resolve` does. `image_ref` is what followed `virtkit/` in MICROVM_IMAGE.
pub fn resolve(cfg: &Config, state_dir: &Path, image_ref: &str) -> Result<ResolvedImage> {
    let rg = cfg.registry.as_ref().context(
        "MICROVM_IMAGE uses the virtkit/ form but the host has no [registry] configured",
    )?;
    let (name, reference) = image::parse_ref(image_ref)?;
    let (resolved, _dir) = block_on(resolve_async(cfg, state_dir, rg, &name, reference))?;
    Ok(resolved)
}

/// Thin CLI counterpart of `resolve`: pull+cache the bundle and return its cache
/// dir (the resolved bundle directory), printed by `main`.
pub fn pull(cfg: Config, image_ref: &str) -> Result<std::path::PathBuf> {
    let (name, reference) = {
        cfg.registry
            .as_ref()
            .context("`registry pull` needs a [registry] section in the config")?;
        image::parse_ref(image_ref)?
    };
    // A CLI pull caches under the config's own state_dir, sharing the exact same
    // cache layout as a job's pull.
    let rg = cfg
        .registry
        .as_ref()
        .expect("registry presence checked above");
    let (_resolved, dir) = block_on(resolve_async(&cfg, cfg.state_dir(), rg, &name, reference))?;
    Ok(dir)
}

/// Resolve a reference to its manifest digest without pulling any blobs — the CLI
/// existence check (`registry inspect`). CI uses it to skip rebuilding a bundle
/// already in the store. Returns the manifest digest; errors (non-zero exit) when
/// the reference is absent or the registry is unreachable.
pub fn inspect(cfg: &Config, image_ref: &str) -> Result<String> {
    let rg = cfg
        .registry
        .as_ref()
        .context("`registry inspect` needs a [registry] section in the config")?;
    let (name, reference) = image::parse_ref(image_ref)?;
    block_on(inspect_async(rg, &name, &reference))
}

async fn inspect_async(rg: &Registry, name: &str, reference: &Reference) -> Result<String> {
    let (client, auth) = client(rg)?;
    let image = match reference {
        Reference::Tag(t) => make_ref(rg, name, t)?,
        Reference::Digest(d) => make_digest_ref(rg, name, d)?,
    };
    resolve_digest(&client, &image, &auth)
        .await
        .with_context(|| format!("{}/{name}: reference not found in the registry", rg.repo))
}

/// `rg` with its repository prefix replaced by `path`, an absolute path on the same registry
/// (empty for its root), and `token`, when given, in place of its credential (a job's own
/// content takes it [`crate::config::JobToken::required`]); without one, it keeps `rg`'s.
/// `None` for a local store or a `repo` naming no host.
pub fn at_path(
    rg: &Registry,
    path: &str,
    token: Option<crate::config::JobToken>,
) -> Option<Registry> {
    let (base, _) = rg.base_url()?;
    let authority = base.split_once("://").map_or(base.as_str(), |(_, a)| a);
    let mut out = rg.clone();
    out.repo = if path.is_empty() {
        authority.to_string()
    } else {
        format!("{authority}/{path}")
    };
    if token.is_some() {
        out.job_token = token;
    }
    Some(out)
}

/// The digest `<name>:<tag>` names, or `None` when the registry says it has no such tag.
async fn tag_digest(
    client: &oci_client::Client,
    auth: &RegistryAuth,
    rg: &Registry,
    name: &str,
    tag: &str,
) -> Result<Option<String>> {
    let image = make_ref(rg, name, tag)?;
    match resolve_digest(client, &image, auth).await {
        Ok(digest) => Ok(Some(digest)),
        Err(e) if is_manifest_unknown(&e) => Ok(None),
        Err(e) => {
            Err(anyhow::Error::new(e)
                .context(format!("resolving {name}:{tag} against {}", rg.repo)))
        }
    }
}

/// The digest `<name>:<tag>` names in `rg`, or `None` when the registry says it has no such
/// tag.
pub fn tag_digest_of(rg: &Registry, name: &str, tag: &str) -> Result<Option<String>> {
    block_on(async {
        let (client, auth) = client(rg)?;
        tag_digest(&client, &auth, rg, name, tag).await
    })
}

/// Pull+cache the bundle `<name>@<digest>`.
pub fn resolve_bundle(
    cfg: &Config,
    state_dir: &Path,
    rg: &Registry,
    name: &str,
    digest: String,
) -> Result<ResolvedImage> {
    let reference = Reference::Digest(digest);
    let (resolved, _) = block_on(resolve_async(cfg, state_dir, rg, name, reference))?;
    Ok(resolved)
}

/// What [`push_once_then_tag`] pushes.
#[derive(Clone, Copy)]
pub enum Pushed<'a> {
    /// The bundle in this directory.
    Bundle(&'a Path),
    /// The whole contents of a qcow2 chain, its backing images included.
    Disk {
        disk: &'a Path,
        /// The directories the chunk views in the chain are read from.
        dirs: &'a ChunkDirs,
        /// Kept with it, for [`fetch_bundle`].
        meta: &'a serde_json::Value,
    },
}

/// Push `what` as `<name>:<first>`, then move `<name>:<then>` onto it. Refused
/// before anything is pushed when `<name>:<first>` exists, so what `first` names never
/// changes; a concurrent push of the same `first` is the caller's to prevent. Returns the
/// manifest digest; when `then` cannot be moved, the error names what `first` holds, which
/// stays published.
pub fn push_once_then_tag(
    rg: &Registry,
    what: Pushed<'_>,
    name: &str,
    first: &str,
    then: &str,
) -> Result<String> {
    if let Some(digest) = tag_digest_of(rg, name, first)? {
        bail!("{}/{name}:{first} already exists ({digest})", rg.repo);
    }
    let digest = match what {
        Pushed::Bundle(dir) => block_on(with_upload_retry("push", |force| {
            push_async(rg, dir, name, first, force)
        }))?,
        Pushed::Disk { disk, dirs, meta } => {
            let total_size = crate::qcow2::Qcow2::open_held(disk, dirs)?.virtual_size();
            // With no parent layers, the push reads the whole chain and uploads only the chunks
            // the registry lacks.
            let (_, _, digest) = push_disk_diff(
                rg,
                name,
                first,
                disk,
                dirs,
                crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk),
                total_size,
                &[],
                &[],
                &[],
                Some(meta.clone()),
            )?;
            digest
        }
    };
    block_on(retag_async(rg, name, &digest, then))
        .with_context(|| format!("{}/{name}:{first} is published as {digest}", rg.repo))?;
    Ok(digest)
}

/// True if `<name>:<tag>` resolves in the registry — a cheap manifest HEAD, no pull.
/// The build instruction-cache existence check; a registry error reads as "absent".
pub fn exists(rg: &Registry, name: &str, tag: &str) -> bool {
    if let Some(root) = rg.local_root() {
        return local::exists(&root, name, tag);
    }
    block_on(async {
        let Ok((client, auth)) = client(rg) else {
            return false;
        };
        let Ok(image) = make_ref(rg, name, tag) else {
            return false;
        };
        resolve_digest(&client, &image, &auth).await.is_ok()
    })
}

/// Give a completed stage's immutable snapshot a tag that status can distinguish
/// from instruction checkpoints. Aliasing the manifest adds no image data.
pub fn record_build_stage(rg: &Registry, snapshot_tag: &str, digest: &str) -> Result<()> {
    let tag = vk_registry::build_stage_tag(snapshot_tag).context("invalid stage snapshot tag")?;
    let name = vk_registry::BUILD_CACHE_REPO;
    if let Some(root) = rg.local_root() {
        let store = vk_registry::Store::open(&root)?.context("stage cache store is absent")?;
        let _lock = store.lock_shared()?;
        let (_, body, ctype) = store
            .get_manifest(name, digest)?
            .context("completed stage manifest is absent")?;
        store.put_manifest(name, &tag, &ctype, &body)?;
        return Ok(());
    }
    block_on(retag_async(rg, name, digest, &tag)).context("recording the completed stage")
}

/// Tag the manifest `<name>@<digest>` as `<name>:<tag>` too, its bytes unchanged.
async fn retag_async(rg: &Registry, name: &str, digest: &str, tag: &str) -> Result<()> {
    let (client, auth) = client(rg)?;
    let source = make_digest_ref(rg, name, digest)?;
    let target = make_ref(rg, name, tag)?;
    // Preserve the bytes: reserializing a manifest can change its digest.
    let (manifest, _) = async {
        authenticate(&client, &source, &auth, &[RegistryOperation::Pull]).await?;
        with_transfer_retry(&format!("reading the manifest of {name}@{digest}"), || {
            client.pull_manifest_raw(&source, &auth, &[OCI_IMAGE_MEDIA_TYPE])
        })
        .await
    }
    .await
    .with_context(|| format!("reading the manifest {name}@{digest}"))?;
    client
        .store_auth_if_needed(target.resolve_registry(), &auth)
        .await;
    let media_type: reqwest::header::HeaderValue = OCI_IMAGE_MEDIA_TYPE.parse()?;
    async {
        authenticate(&client, &target, &auth, &[RegistryOperation::Push]).await?;
        with_transfer_retry(&format!("pushing the manifest to {target}"), || {
            client.push_manifest_raw(&target, manifest.clone(), media_type.clone())
        })
        .await
    }
    .await
    .with_context(|| format!("tagging {name}@{digest} as {tag}"))?;
    Ok(())
}

/// [`exists`] for every tag at once, in order — so a stage of thirty steps learns where it
/// resumes in one request, not thirty. A vk-registry answers the whole batch from one
/// `POST /vk/manifests/exists`; a registry without that endpoint (an older vk-registry, a
/// generic OCI one) gets the manifest HEADs instead, in flight together. A registry error
/// reads as "absent" per tag.
pub fn exists_many(rg: &Registry, name: &str, tags: &[&str]) -> Vec<bool> {
    if tags.is_empty() {
        // Every single-step stage asks this (its only step is the final, probed elsewhere);
        // answer without opening a client or the local store.
        return Vec::new();
    }
    if let Some(root) = rg.local_root() {
        return local::exists_many(&root, name, tags);
    }
    block_on(async {
        if let Some(present) = exists_batch(rg, name, tags).await {
            return present;
        }
        let Ok((client, auth)) = client(rg) else {
            return vec![false; tags.len()];
        };
        use futures::StreamExt;
        // Bounded like the chunk fetches: a long stage must not open a connection per step.
        const PROBE_CONCURRENCY: usize = 16;
        // The references are built up front so the stream owns what it hands each probe;
        // borrowing `tags`' items through the closure trips the compiler's lifetime check
        // on the async block.
        let images: Vec<Option<OciReference>> = tags
            .iter()
            .map(|tag| make_ref(rg, name, tag).ok())
            .collect();
        if let Some(image) = images.iter().flatten().next()
            && authenticate(&client, image, &auth, &[RegistryOperation::Pull])
                .await
                .is_err()
        {
            return vec![false; tags.len()];
        }
        let (client, auth) = (&client, &auth);
        futures::stream::iter(images)
            .map(|image| async move {
                match image {
                    Some(image) => manifest_digest(client, &image, auth).await.is_ok(),
                    None => false,
                }
            })
            .buffered(PROBE_CONCURRENCY)
            .collect()
            .await
    })
}

/// Registries keyed by `lock_base` that returned 404 or 405 for `POST /vk/manifests/exists`
/// (older vk-registry or another registry). Remember them for this process so each stage
/// does not repeat the unsupported request before falling back.
static NO_EXISTS_BATCH: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

/// The whole batch in one request, or `None` to fall back to a HEAD per tag: the registry
/// has no such endpoint (remembered), or the request failed for any other reason — the
/// per-tag HEADs then decide, as they would have without this.
async fn exists_batch(rg: &Registry, name: &str, tags: &[&str]) -> Option<Vec<bool>> {
    let base = lock_base(rg)?;
    if NO_EXISTS_BATCH.lock().unwrap().contains(&base) {
        return None;
    }
    let http = http_client(rg).ok()?;
    let auth = cred(rg).ok()?;
    let resp = auth
        .apply(http.post(format!("{base}{}", vk_registry::EXISTS_PATH)))
        .query(&[("name", name)])
        .json(&serde_json::json!({ "tags": tags }))
        .send()
        .await
        .ok()?;
    if matches!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
    ) {
        NO_EXISTS_BATCH.lock().unwrap().insert(base);
        return None;
    }
    if !resp.status().is_success() {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Answer {
        present: Vec<bool>,
    }
    let answer: Answer = resp.json().await.ok()?;
    // An answer of the wrong shape is no answer.
    (answer.present.len() == tags.len()).then_some(answer.present)
}

/// Try to pull a bundle tagged `<name>:<tag>` (a content fingerprint) and place its
/// `runner.ext4` at `dest`, for the build-sharing path: a
/// worktree reuses a bundle another already built+pushed instead of rebuilding.
/// Returns `Ok(false)` when the tag is absent (or the registry is unreachable) — the
/// caller then builds. The sparse reassembly is byte-exact, so the placed ext4 keeps
/// its fingerprint UUID and reads as fresh on the next run.
/// Reassemble a cached bundle's ext4 at `dest`, returning the manifest digest it resolved
/// the tag to (`None` if the tag is absent). The caller pins that digest so a later diff
/// push re-chunks against *exactly* this content, even if a concurrent build clobbers the
/// tag with byte-different (equivalent) bytes in between.
/// `label` is the human name shown in the pull progress lines (e.g. the Dockerfile
/// stage being restored) instead of the opaque `<repo>@<digest>` — the cache repo is
/// always `build-cache`, so the digest alone is unreadable in a job trace. Pass `name`
/// when there is no better label.
pub fn try_pull_ext4(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: &Path,
    label: &str,
) -> Result<Option<String>> {
    if let Some(root) = rg.local_root() {
        return local::try_pull_ext4(&root, name, tag, dest);
    }
    block_on(try_pull_ext4_async(
        rg,
        name,
        tag,
        dest,
        label,
        &Arc::default(),
    ))
}

async fn try_pull_ext4_async(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: &Path,
    label: &str,
    pool: &Arc<ChunkPool>,
) -> Result<Option<String>> {
    let (client, auth) = client(rg)?;
    let image = make_ref(rg, name, tag)?;
    // Absent tag (or an unreachable registry) -> build locally; only a *found* bundle
    // that then fails to pull is a hard error.
    let Ok(digest) = resolve_digest(&client, &image, &auth).await else {
        return Ok(None);
    };
    let staged = staging_bundle(dest, ".vkpull-");
    let cache = ChunkCache::create(tier_above(&staged))?;
    let at = dir_of(dest);
    let scratch =
        Dir::create_all(at, 0o777).with_context(|| format!("opening {}", at.display()))?;
    let scratch = Arc::new(scratch);
    let bundle = scratch.hold(
        staged
            .file_name()
            .context("a staging bundle with no name")?,
    );
    // Unconditionally, and before `pull_into` takes the lock: the name identifies the
    // artifact, not the digest, so a bundle left at this path by an earlier pull for a
    // different digest would otherwise satisfy `pull_into`'s `bundle_present` short-circuit
    // and be served as this pull's result.
    remove_bundle(&bundle)?;
    let dref = make_digest_ref(rg, name, &digest)?;
    pull_into(
        &client, &auth, &dref, name, &digest, &bundle, label, pool, &cache,
    )
    .await?;
    let placing = || format!("placing pulled ext4 at {}", dest.display());
    let name = dest.file_name().with_context(placing)?;
    scratch
        .at(bundle.name())
        .join("runner.ext4")
        .rename(&scratch.at(name))
        .with_context(placing)?;
    let _ = remove_bundle(&bundle);
    still_named(&scratch)?;
    Ok(Some(digest))
}

/// The lease a build holds on the store blobs its lazy views read by path: one lease, which
/// every restore from a local store adds to, held for as long as the build (see
/// [`vk_registry::Lease`]). Without it, a gc of the store may sweep a view's chunks from under
/// the guest reading them once their tag is gone.
#[derive(Default)]
pub struct BuildLease {
    lease: std::sync::Mutex<Option<vk_registry::Lease>>,
    /// A failure to lease is said once per build.
    warned: std::sync::atomic::AtomicBool,
}

impl BuildLease {
    /// Lease `hexes` from `store` under the shared lock used to resolve them. Return success.
    fn add<'a>(
        &self,
        store: &vk_registry::Store,
        held: &vk_registry::LockGuard,
        hexes: impl IntoIterator<Item = &'a str>,
    ) -> bool {
        let mut slot = self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let added = (|| -> Result<()> {
            let lease = match &mut *slot {
                Some(lease) => lease,
                None => slot.insert(store.lease(held)?),
            };
            lease.add(held, hexes)
        })();
        match added {
            Ok(()) => true,
            Err(e) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "virtkit: build cache: cannot lease the chunks of a restore ({e:#}); \
                         restoring in full instead"
                    );
                }
                false
            }
        }
    }
}

/// What [`try_pull_ext4_lazy`] wrote a view of.
pub struct LazyView {
    /// The manifest digest of the bundle.
    pub digest: String,
    /// `false` for a view over a local store whose chunks were not leased — none was asked for,
    /// or it could not be had — which a gc of the store may break, and for an image of a local
    /// store no view can read, which none is written of: read it in full instead.
    pub protected: bool,
    /// The directory the view was made over, which the view names by path only: what reads the
    /// view is handed this one, as another may be at that path by then.
    pub dir: Arc<Dir>,
}

impl LazyView {
    /// Reassemble at `dest` the image `name` this is no view of to read (not
    /// [`Self::protected`]), from the local store it was found in, whatever is at that one's
    /// path by now. By digest: the tag may have moved since.
    pub fn restore(&self, name: &str, dest: &Path) -> Result<Option<String>> {
        let store = vk_registry::Store::new_in(Arc::clone(&self.dir))?;
        local::restore_ext4(&store, self.dir.shown(), name, &self.digest, dest)
    }
}

/// Lazy counterpart of [`try_pull_ext4`]: ensure every chunk of the cached bundle is
/// present in the local chunk cache (fetching over the network on a miss, exactly like a
/// normal restore would), then write a `.vk_ro_img` manifest at `dest` instead of
/// reassembling a raw ext4 — the decompress-and-write of each chunk's bytes happens lazily,
/// only for the ranges a guest boot actually reads. Returns `None` if the registry says it has
/// no such tag; a lookup it refuses or fails is an error. `meter`, when set, counts the chunks
/// in as they land; a local store reads no chunk here, so it leaves the meter alone. A view over
/// a local store adds its chunks to `lease`.
pub fn try_pull_ext4_lazy(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: &Path,
    label: &str,
    meter: Option<&TransferMeter>,
    lease: Option<&BuildLease>,
) -> Result<Option<LazyView>> {
    pull_lazy(rg, name, tag, ViewTo::Path(dest), label, meter, lease)
}

/// [`try_pull_ext4_lazy`] into the chunk cache `cache`, whatever `dest` is beside: the view
/// names it by its path. `dest` must be free, in the directory it holds. Over a local store,
/// whose blobs a view reads in place, the chunks are not leased.
pub fn try_pull_ext4_lazy_into(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: &Held,
    label: &str,
    cache: &ChunkCache,
) -> Result<Option<LazyView>> {
    let to = ViewTo::Held { dest, cache };
    pull_lazy(rg, name, tag, to, label, None, None)
}

/// Where a lazy pull writes its view.
#[derive(Clone, Copy)]
enum ViewTo<'a> {
    /// At a path, replacing what is there, over the chunk cache a restore there uses.
    Path(&'a Path),
    /// As a new file of a directory held, over `cache`.
    Held {
        dest: &'a Held,
        cache: &'a ChunkCache,
    },
}

impl ViewTo<'_> {
    /// Write the view over `chunks`, found under `cache_dir`.
    fn write(self, total_size: u64, cache_dir: &Path, chunks: &[LazyChunk]) -> Result<()> {
        let layout = VK_RO_IMG_LAYOUT_STORE_ROOT;
        match self {
            ViewTo::Path(dest) => write_vk_ro_img(dest, total_size, layout, cache_dir, chunks),
            ViewTo::Held { dest, .. } => {
                let bytes = vk_ro_img(total_size, layout, cache_dir, chunks)?;
                // Under another name first: a sweep of an earlier release reads a view in the
                // making, and gives up on one cut short.
                let mut tmp = dest.name().to_os_string();
                tmp.push(".tmp");
                let tmp = dest.dir().hold(&tmp);
                (tmp.create_new(0o666))
                    .and_then(|mut file| std::io::Write::write_all(&mut file, &bytes))
                    .with_context(|| format!("writing {tmp}"))?;
                #[cfg(test)]
                dest.dir().hooks().fire(chunkcache::hook::VIEW_WRITTEN)?;
                // The directory is this pull's own, so nothing is there. Not every filesystem can
                // refuse to replace what is.
                (tmp.rename(dest)).with_context(|| format!("placing {tmp} at {dest}"))
            }
        }
    }

    /// The chunk cache. Beside a path, the one the eager path uses (same staging-bundle path
    /// shape, see `tier_above`), so a lazy and an eager restore of the same image share one
    /// regardless of which ran first.
    fn cache(self) -> Result<ChunkCache> {
        match self {
            ViewTo::Path(dest) => ChunkCache::create(tier_above(&staging_bundle(dest, ".vkpull-"))),
            ViewTo::Held { cache, .. } => Ok(cache.clone()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pull_lazy(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: ViewTo<'_>,
    label: &str,
    meter: Option<&TransferMeter>,
    lease: Option<&BuildLease>,
) -> Result<Option<LazyView>> {
    if let Some(root) = rg.local_root() {
        return local::try_pull_ext4_lazy(&root, name, tag, dest, lease);
    }
    let pulled = block_on(try_pull_ext4_lazy_async(
        rg,
        name,
        tag,
        dest,
        label,
        meter,
        &Arc::default(),
    ))?;
    Ok(pulled.map(|(digest, dir)| LazyView {
        digest,
        protected: true,
        dir,
    }))
}

/// How far a pull has got, in the compressed bytes its manifest lists — read by the build's
/// plain-progress heartbeat while the pull runs on another thread. `total` is 0 until the
/// pull has its manifest.
#[derive(Debug, Default)]
pub struct TransferMeter {
    done: AtomicU64,
    total: AtomicU64,
}

impl TransferMeter {
    /// Zero both figures, for a phase about to start a pull of its own.
    pub fn reset(&self) {
        self.start(0);
    }
    /// A pull of `total` bytes is starting.
    pub fn start(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
    }
    pub fn add(&self, n: u64) {
        self.done.fetch_add(n, Ordering::Relaxed);
    }
    /// `(done, total)`.
    pub fn get(&self) -> (u64, u64) {
        (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_pull_ext4_lazy_async(
    rg: &Registry,
    name: &str,
    tag: &str,
    dest: ViewTo<'_>,
    label: &str,
    meter: Option<&TransferMeter>,
    pool: &Arc<ChunkPool>,
) -> Result<Option<(String, Arc<Dir>)>> {
    let (client, auth) = client(rg)?;
    // A digest (`sha256:…`) pins content a tag may since have moved off, as in `fetch_bundle`.
    let image = if tag.starts_with("sha256:") {
        make_digest_ref(rg, name, tag)?
    } else {
        make_ref(rg, name, tag)?
    };
    let digest = match resolve_digest(&client, &image, &auth).await {
        Ok(digest) => digest,
        Err(e) if is_manifest_unknown(&e) => return Ok(None),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("resolving {image}"))),
    };
    let dref = make_digest_ref(rg, name, &digest)?;
    let (manifest, _) =
        with_transfer_retry(&format!("pulling the manifest of {name}@{digest}"), || {
            client.pull_manifest(&dref, &auth)
        })
        .await
        .with_context(|| format!("pulling the manifest of {name}@{digest}"))?;
    let manifest = match manifest {
        OciManifest::Image(m) => m,
        OciManifest::ImageIndex(_) => bail!("{name}@{digest} is an image index, not a bundle"),
    };
    check_descriptors(&manifest).with_context(|| format!("{name}@{digest}"))?;
    let layers = chunk_layers(manifest.layers).with_context(|| format!("{name}@{digest}"))?;
    let config = pull_blob_bytes(&client, &dref, &manifest.config, MAX_CONFIG_BLOB).await?;
    let config: BundleConfig =
        serde_json::from_slice(&config).context("parsing the bundle config blob")?;
    let total_size = config.total_size;
    check_placed(&layers, total_size).with_context(|| format!("{name}@{digest}"))?;

    let layer_size = |l: &OciDescriptor| u64::try_from(l.size).unwrap_or(0);
    if let Some(m) = meter {
        m.start(layers.iter().map(layer_size).sum());
    }

    let cache = dest.cache()?;
    // The one directory the chunks are found and published in, and the view reads: there even
    // for an image with none.
    let dir = cache
        .dir()
        .with_context(|| format!("opening {}", cache.path().display()))?;

    let source = Arc::new(ChunkSource {
        client,
        image: dref,
        cache: cache.clone(),
        pool: Arc::clone(pool),
    });
    let mut counts = RestoreCounts::default();
    let mut chunks = Vec::with_capacity(layers.len());
    let downloads = group_chunks(layers).into_iter().map(|places| {
        let source = Arc::clone(&source);
        async move {
            // Bounded here as the eager path's reassembly is: the lazy view decodes each
            // chunk to exactly this length later, on demand.
            let length = same_length(&places, total_size)?;
            // Ensures the blob is in the local cache (network fetch on a miss) — the
            // decompress-and-place step the eager path does next is what we skip.
            let (codec, was_fetched) = ensure_chunk(&source, &places[0], length).await?;
            let mut chunks = Vec::with_capacity(places.len());
            for layer in &places {
                chunks.push(LazyChunk {
                    offset: chunk_bounds(layer, total_size)?.0,
                    length: u32::try_from(length).context("chunk length")?,
                    codec,
                    digest: digest_bytes(&layer.digest)?,
                });
            }
            let size = places.iter().map(layer_size).sum::<u64>();
            Ok((chunks, size, was_fetched))
        }
    });
    spawn_chunks(downloads, |(landed, size, was_fetched)| {
        if let Some(m) = meter {
            m.add(size);
        }
        counts.add(was_fetched, landed.len());
        chunks.extend(landed);
    })
    .await?;
    chunks.sort_unstable_by_key(|c| c.offset);

    dest.write(config.total_size, &cache.path(), &chunks)?;

    crate::quiet::note!(
        "virtkit: registry: {label}: {} chunks ({counts}, lazy restore)",
        counts.total()
    );
    Ok(Some((digest, dir)))
}

/// Push a built `ext4` to the registry as a bundle tagged `<name>:<tag>` (its content
/// fingerprint), so other worktrees can pull it instead of rebuilding. Best-effort:
/// the caller treats a failure as non-fatal (the image was built locally regardless).
pub fn push_ext4(
    rg: &Registry,
    name: &str,
    tag: &str,
    ext4: &Path,
    boot_kind: &str,
) -> Result<String> {
    if let Some(root) = rg.local_root() {
        return local::push_ext4(&root, name, tag, ext4, boot_kind);
    }
    block_on(push_ext4_async(rg, name, tag, ext4, boot_kind))
}

async fn push_ext4_async(
    rg: &Registry,
    name: &str,
    tag: &str,
    ext4: &Path,
    boot_kind: &str,
) -> Result<String> {
    let bundle = staging_bundle(ext4, ".vkpush-");
    let _ = std::fs::remove_dir_all(&bundle);
    std::fs::create_dir_all(&bundle).with_context(|| format!("creating {}", bundle.display()))?;
    let runner = bundle.join("runner.ext4");
    // hardlink the ext4 into the staging bundle to avoid copying a multi-GB file;
    // fall back to a copy if hardlinking is not possible (different filesystem).
    if std::fs::hard_link(ext4, &runner).is_err() {
        std::fs::copy(ext4, &runner).with_context(|| format!("copying {}", ext4.display()))?;
    }
    std::fs::write(bundle.join("boot.kind"), boot_kind).context("writing boot.kind")?;
    let r = with_upload_retry("push", |force| push_async(rg, &bundle, name, tag, force)).await;
    let _ = std::fs::remove_dir_all(&bundle);
    r
}

/// Fetch a cached bundle's chunk layer descriptors (with their offset/length
/// annotations) plus its total size, *without* reassembling the image — the parent
/// state a diff push builds on. Returns `None` if the tag is absent.
pub fn fetch_chunks(
    rg: &Registry,
    name: &str,
    tag: &str,
) -> Result<Option<(Vec<OciDescriptor>, u64)>> {
    Ok(fetch_bundle(rg, name, tag)?.map(|b| (b.chunks, b.total_size)))
}

/// A cached bundle as [`fetch_bundle`] reads it.
pub struct FetchedBundle {
    /// The manifest's digest, which names this content whatever the tag says later.
    pub digest: String,
    pub chunks: Vec<OciDescriptor>,
    pub total_size: u64,
    /// What [`push_disk_diff`] recorded with it.
    pub meta: Option<serde_json::Value>,
}

/// [`fetch_chunks`], with the `meta` the bundle was pushed with. `tag` may be a digest.
pub fn fetch_bundle(rg: &Registry, name: &str, tag: &str) -> Result<Option<FetchedBundle>> {
    if let Some(root) = rg.local_root() {
        return local::fetch_bundle(&root, name, tag);
    }
    block_on(fetch_bundle_async(rg, name, tag))
}

async fn fetch_bundle_async(rg: &Registry, name: &str, tag: &str) -> Result<Option<FetchedBundle>> {
    let (client, auth) = client(rg)?;
    // A pinned parent is passed by immutable digest (`sha256:…`), which must be resolved
    // as a digest reference — `make_ref` would build an unparseable `:sha256:…` tag. A
    // plain tag is resolved to its current digest first.
    let image = if tag.starts_with("sha256:") {
        make_digest_ref(rg, name, tag)?
    } else {
        make_ref(rg, name, tag)?
    };
    let digest = match resolve_digest(&client, &image, &auth).await {
        Ok(digest) => digest,
        Err(e) if is_manifest_unknown(&e) => return Ok(None),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("resolving {image}"))),
    };
    let dref = make_digest_ref(rg, name, &digest)?;
    let (manifest, _) =
        with_transfer_retry(&format!("pulling the manifest of {name}@{digest}"), || {
            client.pull_manifest(&dref, &auth)
        })
        .await
        .with_context(|| format!("pulling the manifest of {name}@{digest}"))?;
    let manifest = match manifest {
        OciManifest::Image(m) => m,
        OciManifest::ImageIndex(_) => bail!("{name}@{digest} is an image index, not a bundle"),
    };
    check_descriptors(&manifest).with_context(|| format!("{name}@{digest}"))?;
    let chunks = chunk_layers(manifest.layers).with_context(|| format!("{name}@{digest}"))?;
    let config = pull_blob_bytes(&client, &dref, &manifest.config, MAX_CONFIG_BLOB).await?;
    let config: BundleConfig =
        serde_json::from_slice(&config).context("parsing the bundle config blob")?;
    Ok(Some(FetchedBundle {
        digest,
        chunks,
        total_size: config.total_size,
        meta: config.meta,
    }))
}

/// A plain file the registry holds: one blob under a single-layer manifest whose layer is a
/// `vk_registry::RAW_FILE_MEDIA_TYPE` — what [`put_raw_file`], the registry's `/upload` form
/// and its plain files (`/files/`, `/s3/`) all write.
pub struct RawFile {
    /// The file's sha256 hex, which is its blob's digest.
    pub sha256: String,
    pub size: u64,
    /// The file's name, when its writer gave one.
    pub title: Option<String>,
}

impl RawFile {
    /// The raw file `manifest` describes, `None` for a manifest of any other shape.
    fn of_manifest(manifest: &[u8]) -> Option<RawFile> {
        let (sha256, size) = vk_registry::raw_file_layer(manifest)?;
        Some(RawFile {
            sha256,
            size,
            title: vk_registry::raw_file_title(manifest),
        })
    }
}

/// The sha256 hex and the size of the file at `path`, read in one pass so the two describe
/// the same bytes.
pub fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut src =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut out = vk_registry::Sha256Writer::new(std::io::sink());
    let size =
        std::io::copy(&mut src, &mut out).with_context(|| format!("reading {}", path.display()))?;
    Ok((out.into_hex().1, size))
}

/// Put the file at `path`, whose sha256 hex and size [`hash_file`] read as `sha256` and
/// `size`, in `rg` as a raw file tagged under each `(name, tag)` of `tags`, `annotations` on
/// its manifest and `title` on its layer. The bytes go up once, streamed, and not at all when
/// the registry already holds them, in which case the manifest names that blob with the
/// size read with its hash. Bytes sent that no longer hash to `sha256` are refused before
/// any tag names them: the registry checks what it is sent, and a store on disk hashes and
/// sizes the file as it stages it.
pub fn put_raw_file(
    rg: &Registry,
    tags: &[(&str, &str)],
    path: &Path,
    sha256: &str,
    size: u64,
    title: Option<&str>,
    annotations: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(root) = rg.local_root() {
        return vk_registry::Store::new(root)?.put_file(tags, path, sha256, title, annotations);
    }
    block_on(put_raw_file_async(
        rg,
        tags,
        path,
        sha256,
        size,
        title,
        annotations,
    ))
}

async fn put_raw_file_async(
    rg: &Registry,
    tags: &[(&str, &str)],
    path: &Path,
    sha256: &str,
    size: u64,
    title: Option<&str>,
    annotations: &BTreeMap<String, String>,
) -> Result<()> {
    let (client, auth) = client(rg)?;
    let digest = format!("sha256:{sha256}");
    let config_digest = sha256_hex(vk_registry::RAW_FILE_EMPTY_CONFIG);
    let layer = OciDescriptor {
        media_type: vk_registry::RAW_FILE_MEDIA_TYPE.to_string(),
        digest: digest.clone(),
        size: i64::try_from(size).with_context(|| format!("{} is too large", path.display()))?,
        annotations: title.map(|t| {
            BTreeMap::from([("org.opencontainers.image.title".to_string(), t.to_string())])
        }),
        ..Default::default()
    };
    for (name, tag) in tags {
        let image = make_ref(rg, name, tag)?;
        client
            .store_auth_if_needed(image.resolve_registry(), &auth)
            .await;
        let ops = [RegistryOperation::Pull, RegistryOperation::Push];
        authenticate(&client, &image, &auth, &ops)
            .await
            .with_context(|| format!("authenticating to {}", rg.repo))?;
        // A registry that already holds the bytes, under this repository or another the
        // caller reads (vk-registry answers for both), mounts them with the manifest.
        if !blob_exists(&client, &image, &digest).await? {
            eprintln!(
                "virtkit: registry: uploading {} ({} MiB)",
                path.display(),
                size >> 20
            );
            with_transfer_retry(&format!("pushing {}", path.display()), || async {
                let file = tokio::fs::File::open(path).await?;
                let stream = futures::StreamExt::map(
                    tokio_util::io::ReaderStream::with_capacity(file, 1 << 22),
                    |r| r.map_err(OciDistributionError::from),
                );
                client
                    .push_blob_stream(&image, stream, &digest, Some(size))
                    .await
            })
            .await
            .with_context(|| format!("pushing {}", path.display()))?;
        }
        if !blob_exists(&client, &image, &config_digest).await? {
            push_blob(
                &client,
                &image,
                bytes::Bytes::from_static(vk_registry::RAW_FILE_EMPTY_CONFIG),
                &config_digest,
            )
            .await
            .context("pushing the raw file config blob")?;
        }
        let manifest = OciManifest::Image(OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
            artifact_type: None,
            config: OciDescriptor {
                media_type: vk_registry::RAW_FILE_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest.clone(),
                size: vk_registry::RAW_FILE_EMPTY_CONFIG.len() as i64,
                ..Default::default()
            },
            layers: vec![layer.clone()],
            subject: None,
            annotations: (!annotations.is_empty()).then(|| annotations.clone()),
        });
        push_manifest(&client, &image, &manifest).await?;
    }
    Ok(())
}

/// The raw file tagged `<name>:<tag>`, without its bytes: `None` when the registry has no
/// such tag, an error when it names something else or the registry cannot be asked. Bumps
/// the tag, as a pull does.
pub fn raw_file(rg: &Registry, name: &str, tag: &str) -> Result<Option<RawFile>> {
    let manifest = if let Some(root) = rg.local_root() {
        // Asking a store that is not there must not make one.
        let Some(store) = vk_registry::Store::open(&root)? else {
            return Ok(None);
        };
        let _lock = store.lock_shared()?;
        store.get_manifest(name, tag)?.map(|(_, bytes, _)| bytes)
    } else {
        block_on(raw_manifest_async(rg, name, tag))?
    };
    let Some(manifest) = manifest else {
        return Ok(None);
    };
    RawFile::of_manifest(&manifest)
        .map(Some)
        .with_context(|| format!("{name}:{tag} is not a plain file"))
}

async fn raw_manifest_async(rg: &Registry, name: &str, tag: &str) -> Result<Option<Vec<u8>>> {
    let (client, auth) = client(rg)?;
    let image = make_ref(rg, name, tag)?;
    authenticate(&client, &image, &auth, &[RegistryOperation::Pull])
        .await
        .with_context(|| format!("authenticating to {}", rg.repo))?;
    let what = format!("pulling the manifest of {name}:{tag}");
    match with_transfer_retry(&what, || {
        client.pull_manifest_raw(&image, &auth, &[OCI_IMAGE_MEDIA_TYPE])
    })
    .await
    {
        Ok((bytes, _)) => Ok(Some(bytes.to_vec())),
        Err(e) if is_manifest_unknown(&e) => Ok(None),
        Err(e) => Err(anyhow::Error::from(e).context(what)),
    }
}

/// Whether a manifest pull failed because the registry has no such manifest — a 404, or an
/// OCI error code saying so — rather than because it could not be asked.
fn is_manifest_unknown(e: &OciDistributionError) -> bool {
    match e {
        OciDistributionError::ImageManifestNotFoundError(_) => true,
        OciDistributionError::ServerError { code, .. } => *code == 404,
        OciDistributionError::RegistryError { envelope, .. } => envelope.errors.iter().any(|e| {
            matches!(
                e.code,
                OciErrorCode::ManifestUnknown | OciErrorCode::NameUnknown | OciErrorCode::NotFound
            )
        }),
        _ => false,
    }
}

/// Fetch `file`, the raw file [`raw_file`] found tagged `<name>:<tag>`, to `dest`, checked
/// against its digest. Written to a staging file beside `dest`, fsynced, then published:
/// unless `replace`, a `dest` that exists is refused rather than replaced, with
/// [`std::io::ErrorKind::AlreadyExists`] in the chain. Returns the file checked, whatever is at
/// `dest` by then.
pub fn pull_raw_file(
    rg: &Registry,
    name: &str,
    tag: &str,
    file: &RawFile,
    dest: &Path,
    replace: bool,
) -> Result<std::fs::File> {
    let mut written = None;
    vk_fs::write_atomic_streamed(dest, 0o644, replace, |out| {
        written = Some(out.try_clone()?);
        if let Some(root) = rg.local_root() {
            let store = vk_registry::Store::open(&root)?
                .with_context(|| format!("no store at {}", root.display()))?;
            // Held only to open the blob: an open blob stays readable even if gc unlinks it,
            // and the copy below can take as long as a multi-GB file does.
            let mut opened = {
                let _lock = store.lock_shared()?;
                store
                    .open_file(name, tag)?
                    .with_context(|| format!("{name}:{tag} went away"))?
            };
            if opened.sha256 != file.sha256 {
                bail!("{name}:{tag} changed while it was fetched");
            }
            let mut hashing = vk_registry::Sha256Writer::new(std::io::BufWriter::new(out));
            // One byte past the size is enough to tell a blob that grew from the file.
            let copied = std::io::copy(
                &mut std::io::Read::take(&mut opened.reader, file.size.saturating_add(1)),
                &mut hashing,
            )?;
            if copied > file.size {
                bail!("{name}:{tag} holds more than its {} bytes", file.size);
            }
            std::io::Write::flush(&mut hashing)?;
            let (_, got) = hashing.into_hex();
            if got != file.sha256 {
                bail!(
                    "{name}:{tag}: fetched sha256 {got}, expected {}",
                    file.sha256
                );
            }
            Ok(())
        } else {
            let image = make_ref(rg, name, tag)?;
            let layer = OciDescriptor {
                media_type: vk_registry::RAW_FILE_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{}", file.sha256),
                size: i64::try_from(file.size)
                    .with_context(|| format!("{name}:{tag} is too large"))?,
                ..Default::default()
            };
            // `pull_blob` checks the bytes against the layer's digest as they stream in.
            block_on(async {
                let (client, auth) = client(rg)?;
                authenticate(&client, &image, &auth, &[RegistryOperation::Pull]).await?;
                pull_blob_into(&client, &image, &layer, out, file.size).await
            })
        }
    })?;
    written.context("nothing was written")
}

/// Push `ext4` as a new bundle tagged `<name>:<tag>`, reusing `parent_layers` for every
/// chunk whose byte range is untouched by `dirty` and re-chunking only the dirty ranges.
/// A parent chunk that overlaps a dirty extent is regenerated whole (one chunk, same
/// offset/length) and the rest are reused verbatim — only the dirty bytes are read,
/// hashed and (if new) compressed/uploaded. When `parent_layers` is empty there is no
/// safe parent to reuse, so the whole qcow2 backing chain is re-chunked. `dirty` is the set
/// of cluster ranges the guest wrote (read from the overlay and pushed as data); `holes` is
/// the logically zero ranges: space freed by discard/trim since the parent, or the image's own
/// explicit-zero clusters. Gaps represent them, clearing parent bytes without publishing
/// chunks. The sets must be disjoint: a parent chunk spanning both is read whole, then only its
/// hole sub-ranges are zeroed; an overlap would erase live bytes. `total_size` is the parent's
/// because the ext4 size is fixed across RUNs. A lazy view under `ext4` is read from the
/// directory `dirs` holds for it, if any. [`push_disk_diff`] with no `meta`.
#[allow(clippy::too_many_arguments)]
pub fn push_ext4_diff(
    rg: &Registry,
    name: &str,
    tag: &str,
    ext4: &Path,
    dirs: &ChunkDirs,
    boot_kind: &str,
    total_size: u64,
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
    parent_layers: &[OciDescriptor],
) -> Result<(Vec<OciDescriptor>, u64, String)> {
    push_disk_diff_within(
        rg,
        name,
        tag,
        ext4,
        dirs,
        boot_kind,
        total_size,
        dirty,
        holes,
        parent_layers,
        None,
        None,
    )
}

/// Run [`push_ext4_diff`] on a partial snapshot. Pass the sorted, disjoint `readable` ranges
/// from [`diff_push_reads`] for the same parent, `dirty` and `holes`. Reads outside those
/// ranges fail. A rejected manifest cannot trigger a retry that reads every chunk.
#[allow(clippy::too_many_arguments)]
pub fn push_ext4_diff_partial(
    rg: &Registry,
    name: &str,
    tag: &str,
    ext4: &Path,
    dirs: &ChunkDirs,
    boot_kind: &str,
    total_size: u64,
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
    parent_layers: &[OciDescriptor],
    readable: &[(u64, u64)],
) -> Result<(Vec<OciDescriptor>, u64, String)> {
    push_disk_diff_within(
        rg,
        name,
        tag,
        ext4,
        dirs,
        boot_kind,
        total_size,
        dirty,
        holes,
        parent_layers,
        None,
        Some(readable),
    )
}

/// Return the sorted, coalesced ranges [`push_ext4_diff_partial`] needs. Regenerating a
/// parent chunk that overlaps `dirty` or `holes` requires the entire chunk. Include dirty
/// bytes outside parent chunks too. Return an error for invalid chunk placements.
///
/// Without a parent, return `None` because the push re-chunks the whole backing chain.
pub fn diff_push_reads(
    parent_layers: &[OciDescriptor],
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
) -> Result<Option<Vec<(u64, u64)>>> {
    if parent_layers.is_empty() {
        return Ok(None);
    }
    let touched = touched_ranges(dirty, holes);
    let mut reads = Vec::new();
    let mut covered = Vec::with_capacity(parent_layers.len());
    for layer in parent_layers {
        let (offset, length) = chunk_placement(layer)?;
        if offset.checked_add(length).is_none() {
            bail!("chunk {} ends past the largest offset", layer.digest);
        }
        covered.push((offset, length));
        if chunk_regenerates(offset, length, &touched) {
            reads.push((offset, length));
        }
    }
    let dirty = coalesce_extents(dirty.to_vec());
    reads.extend(subtract_extents(&dirty, &coalesce_extents(covered)));
    reads.retain(|&(_, l)| l > 0);
    Ok(Some(coalesce_extents(reads)))
}

/// Sort `ranges` and merge the overlapping or touching ones.
fn coalesce_extents(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (o, l) in ranges {
        let end = o.saturating_add(l);
        match out.last_mut() {
            Some(last) if o <= last.0 + last.1 => last.1 = (last.0 + last.1).max(end) - last.0,
            _ => out.push((o, end - o)),
        }
    }
    out
}

/// Fail unless `[offset, offset + len)` lies within `readable` (sorted, disjoint), the ranges a
/// partial snapshot holds; `None` means the whole disk is readable.
fn ensure_readable(
    readable: Option<&[(u64, u64)]>,
    offset: u64,
    len: u64,
    disk: &Path,
) -> Result<()> {
    let Some(readable) = readable else {
        return Ok(());
    };
    let Some(end) = offset.checked_add(len) else {
        bail!(
            "{}: a read at {offset} of {len} bytes ends past the largest offset",
            disk.display()
        );
    };
    if len > 0 && !subtract_extents(&[(offset, len)], readable).is_empty() {
        bail!(
            "{} is a partial snapshot missing bytes {offset}..{end} required for this push",
            disk.display()
        );
    }
    Ok(())
}

/// Push `disk` as `<name>:<tag>` using [`push_ext4_diff`]'s format, with `meta` in the bundle
/// config for [`fetch_bundle`]. `total_size` is the disk's virtual size, equal to the parent's
/// when reusing `parent_layers`.
#[allow(clippy::too_many_arguments)]
pub fn push_disk_diff(
    rg: &Registry,
    name: &str,
    tag: &str,
    disk: &Path,
    dirs: &ChunkDirs,
    boot_kind: &str,
    total_size: u64,
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
    parent_layers: &[OciDescriptor],
    meta: Option<serde_json::Value>,
) -> Result<(Vec<OciDescriptor>, u64, String)> {
    push_disk_diff_within(
        rg,
        name,
        tag,
        disk,
        dirs,
        boot_kind,
        total_size,
        dirty,
        holes,
        parent_layers,
        meta,
        None,
    )
}

/// [`push_disk_diff`] reading only `readable` of `disk` when given (see
/// [`push_ext4_diff_partial`]).
#[allow(clippy::too_many_arguments)]
fn push_disk_diff_within(
    rg: &Registry,
    name: &str,
    tag: &str,
    disk: &Path,
    dirs: &ChunkDirs,
    boot_kind: &str,
    total_size: u64,
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
    parent_layers: &[OciDescriptor],
    meta: Option<serde_json::Value>,
    readable: Option<&[(u64, u64)]>,
) -> Result<(Vec<OciDescriptor>, u64, String)> {
    if let Some(root) = rg.local_root() {
        return local::push_disk_diff(
            &root,
            name,
            tag,
            disk,
            dirs,
            boot_kind,
            total_size,
            dirty,
            holes,
            parent_layers,
            meta,
            readable,
        );
    }
    let attempt = |force: bool| {
        push_disk_diff_async(
            rg,
            name,
            tag,
            disk,
            dirs,
            boot_kind,
            total_size,
            dirty,
            holes,
            parent_layers,
            meta.clone(),
            readable,
            force,
        )
    };
    block_on(diff_push_retry(readable.is_some(), attempt))
}

/// Use [`with_upload_retry`] for full snapshots. For partial snapshots, explain why a
/// missing blob prevents a retry without deduplication. It would require every chunk.
async fn diff_push_retry<T, F, Fut>(partial: bool, mut attempt: F) -> Result<T>
where
    F: FnMut(bool) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    if !partial {
        return with_upload_retry("diff push", attempt).await;
    }
    match attempt(false).await {
        Err(e) if is_manifest_blob_unknown(&e) => Err(e).context(
            "the registry refused the deduplicated manifest, and this push reads a partial \
             snapshot that cannot be re-pushed without dedup",
        ),
        r => r,
    }
}

#[allow(clippy::too_many_arguments)]
async fn push_disk_diff_async(
    rg: &Registry,
    name: &str,
    tag: &str,
    disk: &Path,
    dirs: &ChunkDirs,
    boot_kind: &str,
    total_size: u64,
    dirty: &[(u64, u64)],
    holes: &[(u64, u64)],
    parent_layers: &[OciDescriptor],
    meta: Option<serde_json::Value>,
    readable: Option<&[(u64, u64)]>,
    force: bool,
) -> Result<(Vec<OciDescriptor>, u64, String)> {
    if force && readable.is_some() {
        bail!(
            "{} is a partial snapshot; a re-push without dedup reads every chunk",
            disk.display()
        );
    }
    let (client, auth) = client(rg)?;
    let image = make_ref(rg, name, tag)?;
    client
        .store_auth_if_needed(image.resolve_registry(), &auth)
        .await;
    let ops = [RegistryOperation::Pull, RegistryOperation::Push];
    authenticate(&client, &image, &auth, &ops)
        .await
        .with_context(|| format!("authenticating to {}", rg.repo))?;
    let transparent = match rg.transparent_zstd {
        Some(b) => b,
        None => detect_transparent_zstd(rg, &image).await,
    };
    let chunkmap = if transparent { None } else { chunkmap_dir() };
    let http = if transparent {
        Some(http_client(rg)?)
    } else {
        None
    };

    // `disk` is the stage's captured overlay (a qcow2 over the stage image); read changed
    // regions from it directly via the native reader — no flat-raw `qemu-img convert`. A
    // parent chunk straddling a dirty extent still reads correctly: `read_at` resolves the
    // unchanged part through the backing chain.
    let mut q = crate::qcow2::Qcow2::open_held(disk, dirs)?;
    let mut layers: Vec<OciDescriptor> = Vec::with_capacity(parent_layers.len());
    let (mut uploaded, mut reused, mut regened, mut added) = (0usize, 0usize, 0usize, 0usize);
    let mut covered: Vec<(u64, u64)> = Vec::with_capacity(parent_layers.len());
    let touched = touched_ranges(dirty, holes);
    for layer in parent_layers {
        let (offset, length) = chunk_placement(layer)?;
        covered.push((offset, length));
        let regenerate = chunk_regenerates(offset, length, &touched);
        // `force` regenerates even an untouched chunk. This reuse is the diff push's
        // dominant dedup and takes no probe at all — the parent's digest goes straight into
        // the manifest — so it is the one a `gc` between the parent push and this one leaves
        // dangling, and skipping it is the whole point of the retry. The bytes are still
        // reachable: `q.read_at` below resolves an untouched chunk through the backing chain.
        if !force && !regenerate {
            layers.push(layer.clone());
            reused += 1;
            continue;
        }
        ensure_readable(readable, offset, length, disk)?;
        // Written and/or partly freed (a content-defined chunk can straddle both): regenerate
        // from the overlay — the read resolves written bytes as data and untouched bytes through
        // the backing chain — then force the fully-freed sub-ranges to zero so a hole never
        // keeps the parent's stale bytes. Freed clusters read safely: imago maps them to zero.
        let mut buf = vec![0u8; length as usize];
        q.read_at(offset, &mut buf).with_context(|| {
            format!("reading {length} bytes at {offset} from {}", disk.display())
        })?;
        zero_ranges(&mut buf, offset, holes);
        regened += 1;
        if buf.iter().all(|&b| b == 0) {
            continue; // fully freed/zeroed since the parent — drop it, the pull leaves a hole
        }
        let (desc, was_uploaded) = put_raw_chunk(
            &client,
            http.as_ref(),
            rg,
            &image,
            transparent,
            chunkmap.as_deref(),
            buf,
            offset,
            length,
            force,
        )
        .await?;
        if was_uploaded {
            uploaded += 1;
        }
        layers.push(desc);
    }
    // Writes into regions that were holes in the parent (e.g. new files in former free
    // space): dirty and covered by no parent chunk. With no parent at all, this must become
    // a full chain re-chunk; otherwise a FROM-scratch stage (or a push after a missed
    // parent) would cache only the dirty overlay clusters and omit untouched disk metadata
    // inherited from its backing image.
    let new_regions = if parent_layers.is_empty() {
        ensure_readable(readable, 0, q.virtual_size(), disk)?;
        q.chain_data_extents()?
    } else {
        covered.sort_unstable();
        let mut dirty_sorted = dirty.to_vec();
        dirty_sorted.sort_unstable();
        subtract_extents(&dirty_sorted, &covered)
    };
    for (start, len) in new_regions {
        ensure_readable(readable, start, len, disk)?;
        // stream this region from the captured overlay (qcow2) via the native reader.
        let reader: Box<dyn std::io::Read + Send> = Box::new(crate::qcow2::RegionReader::new(
            crate::qcow2::Qcow2::open_held(disk, dirs)?,
            start,
            len,
        ));
        for (desc, was_uploaded) in chunk_region(
            &client,
            http.as_ref(),
            rg,
            &image,
            transparent,
            chunkmap.as_deref(),
            reader,
            start,
            disk,
            force,
        )
        .await?
        {
            if was_uploaded {
                uploaded += 1;
            }
            layers.push(desc);
            added += 1;
        }
    }
    crate::quiet::note!(
        "virtkit: registry: {} chunks ({reused} reused, {regened} re-chunked, {added} added, {uploaded} uploaded)",
        layers.len()
    );

    let config = BundleConfig {
        total_size,
        chunk_count: layers.len(),
        boot_kind: boot_kind.to_string(),
        compression: "zstd".to_string(),
        has_kernel: false,
        has_initrd: false,
        // The build-sharing path pushes a disk by fingerprint; no runtime config rides it.
        run_config: None,
        meta,
    };
    let config_json = serde_json::to_vec(&config).context("serializing the bundle config")?;
    let config_digest = sha256_hex(&config_json);
    let config_desc = OciDescriptor {
        media_type: CONFIG_MEDIA_TYPE.to_string(),
        digest: config_digest.clone(),
        size: config_json.len() as i64,
        ..Default::default()
    };
    if force || !blob_exists(&client, &image, &config_digest).await? {
        push_blob(&client, &image, config_json.into(), &config_digest)
            .await
            .context("pushing the bundle config blob")?;
    }
    // Keep the layer list to hand back: the next instruction's diff push uses it as its
    // parent in-memory, skipping a re-fetch of this manifest from the registry.
    let ret_layers = layers.clone();
    let manifest = OciManifest::Image(OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
        artifact_type: Some(ARTIFACT_TYPE.to_string()),
        config: config_desc,
        layers,
        subject: None,
        annotations: None,
    });
    let digest = push_manifest(&client, &image, &manifest).await?;
    crate::quiet::note!(
        "virtkit: registry: pushed {}/{name}:{tag} -> {digest}",
        rg.repo
    );
    Ok((ret_layers, total_size, digest))
}

/// Push `manifest` to `image` and return its `sha256:` digest. oci-client's
/// `push_manifest` returns a `Location` URL; using it as a digest breaks
/// `FROM <stage>` chunk reuse and completed-stage aliases.
async fn push_manifest(
    client: &oci_client::Client,
    image: &OciReference,
    manifest: &OciManifest,
) -> Result<String> {
    let body = bytes::Bytes::from(
        serde_json::to_vec(manifest).context("serializing the bundle manifest")?,
    );
    let digest = sha256_hex(&body);
    let media_type: reqwest::header::HeaderValue = OCI_IMAGE_MEDIA_TYPE.parse()?;
    let (body, media_type) = (&body, &media_type);
    with_transfer_retry(&format!("pushing the manifest to {image}"), || {
        client.push_manifest_raw(image, body.clone(), media_type.clone())
    })
    .await
    .with_context(|| format!("pushing the bundle manifest to {image}"))?;
    Ok(digest)
}

/// Whether a push failed because the registry does not hold a blob the manifest names.
///
/// A push dedups by asking `blob_exists` before uploading, and a registry that answers for
/// content it cannot actually serve under this repository — a stale answer, a pull-through
/// cache, a `gc` that swept between the probe and the manifest — makes the push skip an
/// upload it needed. The registry catches that at the manifest `PUT`; this recognises it so
/// the push can be retried honestly instead of failing.
///
/// `oci_client` surfaces a 4xx as `ServerError` with the raw body, not as its parsed
/// `RegistryError`, so the OCI envelope is parsed here.
fn is_manifest_blob_unknown(err: &anyhow::Error) -> bool {
    let names_it = |env: &OciEnvelope| {
        env.errors
            .iter()
            .any(|e| e.code == OciErrorCode::ManifestBlobUnknown)
    };
    err.chain().any(|e| {
        match e.downcast_ref::<OciDistributionError>() {
            // Our registry answers 400, which is what the spec prescribes; accept any
            // client-error status so a stricter or looser registry is handled too. There
            // is no loop to worry about — the retry happens at most once.
            //
            // The manifest-PUT path hands a 4xx back as `ServerError` with the body
            // un-parsed; `oci_client`'s other 4xx path parses it into `RegistryError`
            // instead. Both are matched, so this does not depend on which one a given
            // version routes a manifest refusal through.
            Some(OciDistributionError::ServerError { code, message, .. }) => {
                (400..500).contains(code)
                    && serde_json::from_str::<OciEnvelope>(message).is_ok_and(|e| names_it(&e))
            }
            Some(OciDistributionError::RegistryError { envelope, .. }) => names_it(envelope),
            _ => false,
        }
    })
}

/// Run a push, and if the registry refuses the manifest because it does not hold a blob the
/// push deduped away, run it once more uploading everything.
///
/// The retry re-reads the source rather than holding every skipped chunk in memory — layers
/// are gigabytes, and this path is the rare one. `attempt`'s argument is "upload
/// unconditionally".
async fn with_upload_retry<T, F, Fut>(what: &str, mut attempt: F) -> Result<T>
where
    F: FnMut(bool) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    match attempt(false).await {
        Err(e) if is_manifest_blob_unknown(&e) => {
            eprintln!(
                "virtkit: registry: {what}: the registry does not hold content this push \
                 skipped uploading; re-pushing without dedup ({e:#})"
            );
            attempt(true)
                .await
                .context("re-pushing without dedup after the registry refused the manifest")
        }
        r => r,
    }
}

/// [`block_on`] polls a push's uploads on one thread. Run CPU- and disk-bound chunk
/// work on the blocking pool so other uploads can keep making progress.
async fn on_blocking_pool<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("a chunk-preparation worker panicked")
}

type RegionChunker = fastcdc::v2020::StreamCDC<std::io::BufReader<Box<dyn std::io::Read + Send>>>;

/// Yield `(is_zero, chunk)` in region order, flagging all-zero chunks. Reading,
/// splitting and checking for zeros run on the blocking pool. The first error ends
/// the stream.
fn chunks_on_blocking_pool(
    chunker: RegionChunker,
) -> impl futures::Stream<Item = Result<(bool, fastcdc::v2020::ChunkData)>> + Send + 'static {
    futures::stream::unfold(Some(chunker), |state: Option<RegionChunker>| async move {
        let mut chunker = state?;
        let read = on_blocking_pool(move || {
            let next = chunker
                .next()
                .map(|c| c.map(|c| (c.data.iter().all(|&b| b == 0), c)));
            (next, chunker)
        })
        .await;
        match read {
            Ok((Some(Ok(next)), chunker)) => Some((Ok(next), Some(chunker))),
            // Asked again, the chunker reads again, without end on a persistent error.
            Ok((Some(Err(e)), _)) => Some((Err(e.into()), None)),
            Ok((None, _)) => None,
            // The chunker went down with the worker that panicked.
            Err(e) => Some((Err(e), None)),
        }
    })
}

/// Process one raw chunk for a push: dedup on its content (raw digest in transparent
/// mode, else the chunkmap over the compressed-digest path), uploading the blob only if
/// absent, or always with `force`. Returns the layer descriptor (carrying
/// `offset`/`length`) and whether a blob was uploaded. Called per chunk by
/// [`chunk_region`], and directly by the diff push for the chunks it regenerates.
#[allow(clippy::too_many_arguments)]
async fn put_raw_chunk(
    client: &oci_client::Client,
    http: Option<&reqwest::Client>,
    rg: &Registry,
    image: &OciReference,
    transparent: bool,
    chunkmap: Option<&Path>,
    raw: Vec<u8>,
    offset: u64,
    length: u64,
    force: bool,
) -> Result<(OciDescriptor, bool)> {
    let (raw, raw_hex) = on_blocking_pool(move || {
        let hex = sha256_hex_raw(&raw);
        (raw, hex)
    })
    .await?;
    if transparent {
        let digest = format!("sha256:{raw_hex}");
        let size = raw.len() as i64;
        let uploaded = if !force && blob_exists(client, image, &digest).await? {
            false
        } else {
            let frame = bytes::Bytes::from(on_blocking_pool(move || zstd_with_size(&raw)).await??);
            let http = http.expect("http client");
            // Restart the upload after an unanswered PUT: the registry may have
            // discarded the old session.
            with_transfer_retry(&format!("pushing chunk {digest}"), || {
                push_blob_zstd(http, rg, image, &digest, frame.clone())
            })
            .await
            .with_context(|| format!("pushing chunk {digest}"))?;
            true
        };
        return Ok((
            chunk_descriptor(CHUNK_MEDIA_TYPE_RAW, &digest, size, offset, length),
            uploaded,
        ));
    }
    if !force
        && let Some(dir) = chunkmap
        && let Some((digest, size)) = chunkmap_get(dir, &raw_hex)
        && blob_exists(client, image, &digest).await?
    {
        return Ok((
            chunk_descriptor(CHUNK_MEDIA_TYPE, &digest, size, offset, length),
            false,
        ));
    }
    let (compressed, digest) = on_blocking_pool(move || -> Result<_> {
        let compressed = zstd_chunk_frame(&raw).context("zstd-compressing a chunk")?;
        let digest = sha256_hex(&compressed);
        Ok((compressed, digest))
    })
    .await??;
    let size = compressed.len() as i64;
    if let Some(dir) = chunkmap {
        chunkmap_put(dir, &raw_hex, &digest, size);
    }
    let uploaded = if !force && blob_exists(client, image, &digest).await? {
        false
    } else {
        push_blob(client, image, compressed.into(), &digest)
            .await
            .with_context(|| format!("pushing chunk {digest}"))?;
        true
    };
    Ok((
        chunk_descriptor(CHUNK_MEDIA_TYPE, &digest, size, offset, length),
        uploaded,
    ))
}

/// The `(start, len)` byte ranges of `path` that hold data (not holes), via
/// `SEEK_DATA`/`SEEK_HOLE`. The ext4 images are sparse — their free space is a hole —
/// so chunking only these extents skips reading/hashing/compressing the (often
/// gigabyte-scale) free region entirely; the pull recreates the gaps as holes.
fn file_data_extents(path: &Path, total_size: u64) -> Result<Vec<(u64, u64)>> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let fd = f.as_raw_fd();
    let mut extents = Vec::new();
    let mut pos: libc::off_t = 0;
    let total = total_size as libc::off_t;
    while pos < total {
        // Only ENXIO means no data remains at or after pos.
        let data = unsafe { libc::lseek(fd, pos, libc::SEEK_DATA) };
        if data < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            // Treating any other error as a hole could discard the remaining data.
            return Err(err).with_context(|| format!("finding the data in {}", path.display()));
        }
        // end of that data run = the next hole (clamped to EOF).
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        let end = if hole < 0 { total } else { hole.min(total) };
        if end > data {
            extents.push((data as u64, (end - data) as u64));
        }
        pos = end;
    }
    Ok(extents)
}

/// Sort written and freed ranges by `(start, len)` and merge overlaps for [`chunk_regenerates`].
/// Keep adjacent ranges separate so an empty chunk at their boundary still matches neither.
fn touched_ranges(dirty: &[(u64, u64)], holes: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut all = [dirty, holes].concat();
    all.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(all.len());
    for (s, l) in all {
        let end = s.saturating_add(l);
        match out.last_mut() {
            Some(last) if s < last.0 + last.1 => last.1 = (last.0 + last.1).max(end) - last.0,
            _ => out.push((s, end - s)),
        }
    }
    out
}

/// Does the parent chunk overlap a written or freed range?
///
/// [`touched_ranges`] returns disjoint half-open ranges sorted by start,
/// so their ends never decrease. Only the first range ending after `offset` needs checking.
/// An empty chunk matches only if its offset lies strictly inside a range. Likewise, an
/// empty range must lie strictly inside the chunk `[offset, offset + length)`.
fn chunk_regenerates(offset: u64, length: u64, touched: &[(u64, u64)]) -> bool {
    let end = offset.saturating_add(length);
    let i = touched.partition_point(|&(s, l)| s + l <= offset);
    touched.get(i).is_some_and(|&(s, _)| s < end)
}

/// Compute `a − b` for half-open `(start, len)` ranges. Both lists must be sorted by start.
fn subtract_extents(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    // Once a range in `b` ends at or before `start`, no later range in `a` can overlap it.
    let mut first = 0;
    for &(start, len) in a {
        let end = start.saturating_add(len);
        while first < b.len() && b[first].0.saturating_add(b[first].1) <= start {
            first += 1;
        }
        let mut cur = start;
        for &(bs, bl) in b[first..].iter().take_while(|&&(bs, _)| bs < end) {
            if bs > cur {
                out.push((cur, bs - cur));
            }
            cur = cur.max(bs.saturating_add(bl));
        }
        if cur < end {
            out.push((cur, end - cur));
        }
    }
    out
}

/// Zero the parts of `buf` (logical bytes starting at `base`) that fall inside any `hole`
/// range. Used when regenerating a parent chunk that straddles freed and live regions: the
/// live bytes stay as read from the overlay, the freed ones become an explicit zero hole.
fn zero_ranges(buf: &mut [u8], base: u64, holes: &[(u64, u64)]) {
    let end = base + buf.len() as u64;
    for &(hs, hl) in holes {
        let (s, e) = (hs.max(base), (hs + hl).min(end));
        if s < e {
            buf[(s - base) as usize..(e - base) as usize].fill(0);
        }
    }
}

/// Content-defined-chunk a `[start, start+len)` region streamed from `reader` (a raw file
/// slice for a full push, or a qcow2 region reader for a diff push), uploading each new
/// chunk. `label` is only for error context.
#[allow(clippy::too_many_arguments)]
async fn chunk_region(
    client: &oci_client::Client,
    http: Option<&reqwest::Client>,
    rg: &Registry,
    image: &OciReference,
    transparent: bool,
    chunkmap: Option<&Path>,
    reader: Box<dyn std::io::Read + Send>,
    start: u64,
    label: &Path,
    force: bool,
) -> Result<Vec<(OciDescriptor, bool)>> {
    use futures::StreamExt;
    // The chunk being read counts toward this limit. At capacity the next read waits,
    // which also bounds parallel hashing and compression for this region.
    const CHUNK_CONCURRENCY: usize = 16;
    let chunker =
        fastcdc::v2020::StreamCDC::new(std::io::BufReader::new(reader), CDC_MIN, CDC_AVG, CDC_MAX);
    let results: Vec<Result<Option<(OciDescriptor, bool)>>> = chunks_on_blocking_pool(chunker)
        .map(|chunk| async move {
            let (zero, chunk) = chunk.with_context(|| format!("chunking {}", label.display()))?;
            if zero {
                return Ok(None); // hole — leave a gap, the pull fills it with zeros
            }
            let offset = start + chunk.offset;
            let length = chunk.length as u64;
            let r = put_raw_chunk(
                client,
                http,
                rg,
                image,
                transparent,
                chunkmap,
                chunk.data,
                offset,
                length,
                force,
            )
            .await?;
            Ok(Some(r))
        })
        .buffer_unordered(CHUNK_CONCURRENCY)
        .collect()
        .await;
    results.into_iter().filter_map(Result::transpose).collect()
}

/// Where a pull or a push stages the bundle it is assembling for `artifact`: a sibling
/// directory named after the artifact's file stem, so no two distinct stems share one. Every
/// artifact staged here is one stage's `<slug>.ext4`, which makes that one bundle per
/// artifact; a caller that ever stages two extensions of a single stem side by side would
/// have to key this on the whole file name instead.
///
/// The name has to come from the artifact rather than from the repo it is pushed to or
/// pulled from, because a build's stages all use the one cache repo and the one scratch dir:
/// a repo-derived name is a single path every stage collides on. Pulls then serialize behind
/// that one path's pull lock instead of restoring at once, and pushes — which take no such
/// lock — wipe and re-link the directory under whichever push is still chunking
/// `runner.ext4` by path, publishing one image's filesystem under another's cache key.
fn staging_bundle(artifact: &Path, prefix: &str) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let parent = artifact.parent().unwrap_or_else(|| Path::new("."));
    // A file stem is a single component already; only the fallback for a path that has none
    // (`/`, `..`) can carry separators, which flattening removes — and the prefix keeps the
    // name from ever *being* `.` or `..`, so the bundle is always one dir below `parent`.
    // Flattened over bytes rather than through a `str`, whose lossy conversion could map two
    // stems onto one name — the very collision this function exists to avoid.
    let stem = artifact.file_stem().unwrap_or(artifact.as_os_str());
    let flat: Vec<u8> = stem
        .as_bytes()
        .iter()
        .map(|&b| if b == b'/' || b == b'\\' { b'_' } else { b })
        .collect();
    let mut name = std::ffi::OsString::from(prefix);
    name.push(std::ffi::OsStr::from_bytes(&flat));
    parent.join(name)
}

/// The directory a pull assembles into before promoting it onto its [`staging_bundle`] by
/// rename. Appended rather than `Path::with_extension`, which replaces everything after the
/// last dot: a bundle name carries the artifact's stem, and stems do hold dots (a registry
/// host inside an image-source name, a Dockerfile `AS node.20`), so replacing would map two
/// bundles onto one directory — which neither one's pull lock, keyed on the bundle path,
/// covers.
fn staging_tmp(bundle: &OsStr) -> OsString {
    let mut name = bundle.to_os_string();
    name.push(".tmp");
    name
}

/// The directory `path` is in, as a path to open.
fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Remove the bundle directory `bundle` names, if there is one, in the directory held.
fn remove_bundle(bundle: &Held) -> Result<()> {
    let removing = || format!("removing {bundle}");
    let dir = match bundle.dir().dir(bundle.name().as_ref()) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(removing),
    };
    let done = vk_fs::remove_tree_in(bundle.dir().as_fd(), bundle.name(), dir.as_fd())
        .with_context(removing)?;
    if !done.skipped.is_empty() {
        bail!(
            "left in place: {}",
            done.kept(bundle.dir().shown()).join(", ")
        );
    }
    Ok(())
}

/// That the directory `dir` is still what its path names, for a caller about to hand out a
/// path below it.
fn still_named(dir: &Dir) -> Result<()> {
    let path = dir.shown().display();
    match dir.names(dir.shown()) {
        Named::Here => Ok(()),
        Named::Elsewhere | Named::Gone => bail!("{path} was replaced or removed during the pull"),
        Named::Unknown(e) => Err(e).with_context(|| format!("looking at {path}")),
    }
}

/// Build the `[registry]` client with anonymous, Basic or Bearer auth. For rustls trust
/// roots (including an optional PEM CA), HTTP timeouts and proxies, [`ChunkTransport`] uses the
/// HTTP client oci-client would build from the same settings — the CA added to the system
/// roots, no timeouts, proxies from the environment — so that chunk downloads can negotiate
/// zstd.
pub fn client(rg: &Registry) -> Result<(oci_client::Client, RegistryAuth)> {
    let mut cfg = ClientConfig::default();
    if rg.insecure {
        cfg.protocol = ClientProtocol::Http;
    }
    // oci-client sets the user agent on each request.
    let http = http_client_builder(rg)?
        .build()
        .context("building the registry HTTP client")?;
    let client = oci_client::Client::new_with_transport(cfg, ChunkTransport(http));
    Ok((client, cred(rg)?.registry_auth()))
}

/// `<registry.repo>/<name>` parsed into an oci-client `Reference` at `tag`/`digest`.
pub fn make_ref(rg: &Registry, name: &str, refr: &str) -> Result<OciReference> {
    let whole = format!("{}/{name}:{refr}", rg.repo);
    whole
        .parse()
        .with_context(|| format!("parsing OCI reference {whole:?}"))
}

/// `<registry.repo>/<name>@<digest>` (digest keeps its `sha256:` prefix), so the
/// manifest is fetched by digest — not as a tag named the bare hex.
fn make_digest_ref(rg: &Registry, name: &str, digest: &str) -> Result<OciReference> {
    // Every digest pulled by reaches here, a registry's answer to a resolve included.
    image::digest_hex(digest).with_context(|| format!("pulling {name}@{digest}"))?;
    let whole = format!("{}/{name}@{digest}", rg.repo);
    whole
        .parse()
        .with_context(|| format!("parsing OCI reference {whole:?}"))
}

async fn push_async(
    rg: &Registry,
    dir: &Path,
    name: &str,
    tag: &str,
    force: bool,
) -> Result<String> {
    let (client, auth) = client(rg)?;
    let image = make_ref(rg, name, tag)?;
    // The granular blob_exists/push_blob/push_manifest calls apply the cached token
    // per request; seed it once (the high-level push() does this for us, we don't
    // use it because we drive dedup with blob_exists ourselves).
    client
        .store_auth_if_needed(image.resolve_registry(), &auth)
        .await;
    let ops = [RegistryOperation::Pull, RegistryOperation::Push];
    authenticate(&client, &image, &auth, &ops)
        .await
        .with_context(|| format!("authenticating to {}", rg.repo))?;

    let ext4 = dir.join("runner.ext4");
    let total_size = std::fs::metadata(&ext4)
        .with_context(|| format!("stat {}", ext4.display()))?
        .len();
    let has_kernel = dir.join("vmlinuz").is_file();
    let has_initrd = dir.join("initrd.img").is_file();
    let mut config = bundle_config_from_dir(dir, total_size, 0, has_kernel, has_initrd)?;

    // CDC + per-chunk zstd, hole-aware: only the file's data extents are read and
    // chunked (the sparse free region — often most of the image — is skipped, the pull
    // recreates it as holes). Each extent's chunks compress + upload concurrently; layer
    // order is irrelevant (reassembly uses each chunk's offset annotation).
    // Host-global cache mapping a raw chunk's sha256 -> the (digest, size) of its
    // zstd blob, so an unchanged chunk on a re-push needs no recompression: we hash
    // the raw bytes (cheaper than compressing), and if the mapped blob is already in
    // the registry we emit its descriptor directly. A miss (or an evicted blob)
    // falls back to compress + record. zstd at a fixed level is deterministic, so the
    // mapping is stable; an entry pointing at an evicted blob just triggers a rebuild.
    // `transparent_zstd`: the registry stores chunks compressed and indexes them by
    // the *uncompressed* digest, so the client uploads raw (no client-side compress,
    // no chunkmap) and dedup is compression-independent. Otherwise the client
    // compresses and the blob is the zstd bytes (the chunkmap skips recompression).
    // Unset = auto: probe the registry's capability (a cooperating regserve), falling
    // back to the compressed-digest path any dumb OCI registry accepts.
    let transparent = match rg.transparent_zstd {
        Some(b) => b,
        None => detect_transparent_zstd(rg, &image).await,
    };
    let chunkmap = if transparent { None } else { chunkmap_dir() };
    // transparent mode uploads zstd frames tagged `Content-Encoding: zstd` via a
    // direct HTTP client (oci-client can't set per-request encodings).
    let http = if transparent {
        Some(http_client(rg)?)
    } else {
        None
    };
    let mut layers: Vec<OciDescriptor> = Vec::new();
    let (mut uploaded, mut skipped) = (0usize, 0usize);
    for (start, len) in file_data_extents(&ext4, total_size)? {
        // stream this data extent from the raw image file.
        let reader: Box<dyn std::io::Read + Send> = {
            let mut f = std::fs::File::open(&ext4)
                .with_context(|| format!("opening {}", ext4.display()))?;
            f.seek(SeekFrom::Start(start))?;
            Box::new(f.take(len))
        };
        for (desc, was_uploaded) in chunk_region(
            &client,
            http.as_ref(),
            rg,
            &image,
            transparent,
            chunkmap.as_deref(),
            reader,
            start,
            &ext4,
            force,
        )
        .await?
        {
            if was_uploaded {
                uploaded += 1;
            } else {
                skipped += 1;
            }
            layers.push(desc);
        }
    }
    let chunk_count = layers.len();
    crate::quiet::note!(
        "virtkit: registry: {chunk_count} chunks ({uploaded} uploaded, {skipped} deduped)"
    );

    // kernel/initrd, when present, as their own raw blobs (small; no chunking).
    if has_kernel {
        layers.push(
            push_file(
                &client,
                &image,
                &dir.join("vmlinuz"),
                KERNEL_MEDIA_TYPE,
                force,
            )
            .await?,
        );
    }
    if has_initrd {
        layers.push(
            push_file(
                &client,
                &image,
                &dir.join("initrd.img"),
                INITRD_MEDIA_TYPE,
                force,
            )
            .await?,
        );
    }

    config.chunk_count = chunk_count;
    let config_json = serde_json::to_vec(&config).context("serializing the bundle config")?;
    let config_digest = sha256_hex(&config_json);
    let config_desc = OciDescriptor {
        media_type: CONFIG_MEDIA_TYPE.to_string(),
        digest: config_digest.clone(),
        size: config_json.len() as i64,
        ..Default::default()
    };
    if force || !blob_exists(&client, &image, &config_digest).await? {
        push_blob(&client, &image, config_json.into(), &config_digest)
            .await
            .context("pushing the bundle config blob")?;
    }

    let manifest = OciManifest::Image(OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
        artifact_type: Some(ARTIFACT_TYPE.to_string()),
        config: config_desc,
        layers,
        subject: None,
        annotations: None,
    });
    let digest = push_manifest(&client, &image, &manifest).await?;
    crate::quiet::note!(
        "virtkit: registry: pushed {}/{name}:{tag} -> {digest}",
        rg.repo
    );
    Ok(digest)
}

/// Push a small file (kernel/initrd) as a single raw blob, returning its layer
/// descriptor. The digest is the sha256 of the raw bytes.
///
/// `force` skips the dedup probe, for [`with_upload_retry`]'s second attempt. It has to
/// reach here as much as anywhere: a kernel blob is shared by every bundle, so it is the
/// most-deduped blob in the store and the likeliest one a probe is stale about.
async fn push_file(
    client: &oci_client::Client,
    image: &OciReference,
    path: &Path,
    media_type: &str,
    force: bool,
) -> Result<OciDescriptor> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let digest = sha256_hex(&data);
    let size = data.len() as i64;
    if force || !blob_exists(client, image, &digest).await? {
        push_blob(client, image, data.into(), &digest)
            .await
            .with_context(|| format!("pushing {}", path.display()))?;
    }
    Ok(OciDescriptor {
        media_type: media_type.to_string(),
        digest,
        size,
        ..Default::default()
    })
}

/// A bundle in its digest-keyed cache dir, as [`ensure_bundle_pulled`] leaves it.
struct CachedBundle {
    dir: Arc<Dir>,
    digest: String,
    /// Whether the call pulled it, rather than finding it.
    pulled: bool,
}

/// Resolve `reference` to its manifest digest and ensure the bundle is present in its
/// digest-keyed cache dir (`<name>/<digest>/` in the tier of `cache`), pulling it if absent.
/// Called by `resolve_async`, which now serves both the primary `virtkit/` job image and a
/// `virtkit/` service unit from one cache entry. The bundle is found and made in the tier
/// opened, which its path must still name in the end. `None` if an eviction took it meanwhile.
async fn ensure_bundle_pulled(
    client: &oci_client::Client,
    auth: &RegistryAuth,
    rg: &Registry,
    cache: &ChunkCache,
    name: &str,
    reference: &Reference,
) -> Result<Option<CachedBundle>> {
    // tag -> digest (or the @digest verbatim), so the cache is content-addressed.
    let digest = match reference {
        Reference::Digest(d) => d.clone(),
        Reference::Tag(tag) => {
            let image = make_ref(rg, name, tag)?;
            resolve_digest(client, &image, auth)
                .await
                .with_context(|| format!("resolving {name}:{tag} against {}", rg.repo))?
        }
    };
    let hex = image::digest_hex(&digest).with_context(|| format!("resolving {name}"))?;
    let tier = cache.tier();
    let opening = || format!("opening {}", tier.at(name));
    let parent = tier
        .dir_or_create(name.as_ref(), 0o777)
        .with_context(opening)?;
    let bundle = Arc::new(parent.into_dir()).hold(hex.as_ref());
    let pulled = !bundle_present(&bundle)?;
    if pulled {
        let image = make_digest_ref(rg, name, &digest)?;
        if let Reference::Digest(_) = reference {
            authenticate(client, &image, auth, &[RegistryOperation::Pull])
                .await
                .with_context(|| format!("authenticating to {}", rg.repo))?;
        }
        let pool = Arc::default();
        pull_into(
            client, auth, &image, name, &digest, &bundle, name, &pool, cache,
        )
        .await?;
    }
    #[cfg(test)]
    tier.hooks().fire(BUNDLE_FOUND)?;
    let dir = match bundle.dir().dir(hex.as_ref()) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {bundle}")),
    };
    still_named(tier)?;
    Ok(Some(CachedBundle {
        dir: Arc::new(dir),
        digest,
        pulled,
    }))
}

/// The point at which a bundle was found or pulled and is yet to be opened, in the hooks of its
/// tier.
#[cfg(test)]
const BUNDLE_FOUND: &str = "vk-image.bundle-found";

/// [`ensure_bundle_pulled`], with a reference on the bundle taken before any sweep, its caller's
/// included, can find it idle: pulled again if one took it first.
async fn reference_bundle(
    client: &oci_client::Client,
    auth: &RegistryAuth,
    rg: &Registry,
    cache: &ChunkCache,
    name: &str,
    reference: &Reference,
) -> Result<(CachedBundle, crate::cachelock::Guard)> {
    for _ in 0..image::REFERENCE_TRIES {
        if let Some(bundle) = ensure_bundle_pulled(client, auth, rg, cache, name, reference).await?
            && let Some(guard) = image::reference_base(&bundle.dir)?
        {
            return Ok((bundle, guard));
        }
    }
    bail!(
        "an image of {} is evicted as soon as pulled",
        cache.tier().at(name)
    )
}

async fn resolve_async(
    cfg: &Config,
    state_dir: &Path,
    rg: &Registry,
    name: &str,
    reference: Reference,
) -> Result<(ResolvedImage, std::path::PathBuf)> {
    let (client, auth) = client(rg)?;
    let cache = ChunkCache::create(&state_dir.join("registry"))?;
    let (bundle, guard) = reference_bundle(&client, &auth, rg, &cache, name, &reference).await?;
    let CachedBundle {
        dir,
        digest,
        pulled,
    } = bundle;
    if pulled {
        image::sweep_orphaned_pulls(cache.tier(), image::Leftovers::Quiet);
        image::gc_idle_in(cache.tier(), cfg.image_cache_idle());
        image::sweep_chunks(&cache);
    }
    let boot_kind = image::read_boot_kind_in(&dir).with_context(|| {
        format!("registry bundle {name}@{digest}: unsupported boot.kind (legacy systemd and unmarked bundles are retired) — rebuild with vk build and re-push")
    })?;
    crate::quiet::note!("virtkit: image {name}@{digest} (registry bundle, {boot_kind:?})");
    let resolved = image::resolved_in(&dir, guard)?;
    still_named(&dir)?;
    Ok((resolved, dir.shown().to_path_buf()))
}

/// Pull the manifest + config + every blob into the directory `bundle` names, its chunks
/// through `cache`, under the shared pull lock, promoting a tmp sibling on success (a killed
/// pull never leaves a half-bundle). Both are in the one parent `bundle` holds, and the
/// sibling is written through its own descriptor: whatever their paths name meanwhile, nothing
/// is made or removed elsewhere.
#[allow(clippy::too_many_arguments)]
async fn pull_into(
    client: &oci_client::Client,
    auth: &RegistryAuth,
    image: &OciReference,
    name: &str,
    digest: &str,
    bundle: &Held,
    label: &str,
    pool: &Arc<ChunkPool>,
    cache: &ChunkCache,
) -> Result<()> {
    let path = bundle.dir().shown().join(bundle.name());
    // `label` (a Dockerfile stage, a bundle name) is what the trace shows; the cache
    // repo is always `build-cache`, so `name@digest` alone is unreadable.
    let mut lock = image::acquire_pull_lock(&path, "pull", label, digest)?;
    if bundle_present(bundle)? {
        return Ok(());
    }
    lock.report(vk_hub_proto::dispatch::Activity::Pulling {
        image: label.to_string(),
    });
    crate::quiet::note!("virtkit: registry: pulling {label} ...");
    let (manifest, _) =
        with_transfer_retry(&format!("pulling the manifest of {name}@{digest}"), || {
            client.pull_manifest(image, auth)
        })
        .await
        .with_context(|| format!("pulling the manifest of {name}@{digest}"))?;
    let manifest = match manifest {
        OciManifest::Image(m) => m,
        OciManifest::ImageIndex(_) => bail!("{name}@{digest} is an image index, not a bundle"),
    };
    check_descriptors(&manifest).with_context(|| format!("{name}@{digest}"))?;
    let chunks =
        chunk_layers(manifest.layers.clone()).with_context(|| format!("{name}@{digest}"))?;

    let config = pull_blob_bytes(client, image, &manifest.config, MAX_CONFIG_BLOB).await?;
    let config: BundleConfig =
        serde_json::from_slice(&config).context("parsing the bundle config blob")?;
    image::parse_boot_kind(Some(&config.boot_kind)).with_context(|| {
        format!("registry bundle {name}@{digest}: unsupported boot.kind (legacy systemd and unmarked bundles are retired) — rebuild with vk build and re-push")
    })?;
    check_placed(&chunks, config.total_size).with_context(|| format!("{name}@{digest}"))?;

    let staged = bundle.dir().hold(&staging_tmp(bundle.name()));
    // An earlier pull's leftover, whose lock is ours now.
    remove_bundle(&staged)?;
    let made = bundle
        .dir()
        .dir_or_create(staged.name().as_ref(), 0o777)
        .with_context(|| format!("creating {staged}"))?;
    if !made.made_any() {
        bail!("creating {staged}: another pull made it meanwhile");
    }
    let tmp = made.into_dir();
    let _staging = Staging::of(&staged, &tmp)?;

    // The chunk digests this bundle is made of. Record them into the staging bundle *now*,
    // before any chunk is fetched into the shared store, so a concurrent `sweep_chunks`
    // (which keys the live set off each present bundle's `chunks.list`) counts this in-flight
    // pull as live and never reclaims a chunk it is still reassembling from. `runner.ext4`,
    // which makes the staging dir a bundle to a sweep, is made after it, so that no sweep
    // reads the list half-written. A later cache GC uses the same list to drop chunk blobs no
    // cached bundle references any more.
    let chunk_hexes = chunks
        .iter()
        .map(|l| image::digest_hex(&l.digest))
        .collect::<Result<Vec<_>>>()?;
    write_new(&tmp, "chunks.list", chunk_hexes.join("\n").as_bytes())
        .context("writing the chunk manifest")?;

    // runner.ext4: create at total_size (a sparse hole), then write each chunk at
    // its offset so the zero gaps between chunks stay holes.
    let ext4 = tmp.at("runner.ext4").to_string();
    let out = create_new(&tmp, "runner.ext4")?;
    out.set_len(config.total_size)
        .with_context(|| format!("sizing {ext4}"))?;
    let total_size = config.total_size;

    // Reassemble the chunks concurrently: each in-flight chunk fetches (network or the
    // local cache) on its own task. Blocking workers overlap CPU-bound zstd decoding with
    // other fetches and decodes. They reuse bytes decoded for digest verification and use
    // `pwrite` to fill disjoint ranges through a shared file. Kernel and initrd follow.
    let source = Arc::new(ChunkSource {
        client: client.clone(),
        image: image.clone(),
        cache: cache.clone(),
        pool: Arc::clone(pool),
    });
    let out = Arc::new(out);
    let ext4 = Arc::<str>::from(ext4);
    let placements = group_chunks(chunks).into_iter().map(|places| {
        let (source, out, ext4) = (Arc::clone(&source), Arc::clone(&out), Arc::clone(&ext4));
        async move {
            let n = places.len();
            Ok((
                place_chunk(&source, places, total_size, out, ext4).await?,
                n,
            ))
        }
    });
    let mut counts = RestoreCounts::default();
    spawn_chunks(placements, |(was_fetched, n)| counts.add(was_fetched, n)).await?;
    drop(out);
    crate::quiet::note!(
        "virtkit: registry: {label}: {} chunks ({counts})",
        counts.total()
    );

    // kernel/initrd (raw blobs), by media type.
    for layer in &manifest.layers {
        match layer.media_type.as_str() {
            KERNEL_MEDIA_TYPE => {
                let file = create_new(&tmp, "vmlinuz")?;
                pull_blob_into(client, image, layer, &file, MAX_BOOT_BLOB).await?;
            }
            INITRD_MEDIA_TYPE => {
                let file = create_new(&tmp, "initrd.img")?;
                pull_blob_into(client, image, layer, &file, MAX_BOOT_BLOB).await?;
            }
            _ => {}
        }
    }

    // The marker that makes a bundle usable, and says how to boot it on a cache hit.
    write_new(&tmp, "boot.kind", config.boot_kind.as_bytes()).context("writing the boot marker")?;
    // Restore the runtime-config sidecar next to runner.ext4, so the boot applies the
    // image's Env/User without baking them into the rootfs (`image::resolved_in`
    // reads it).
    if let Some(rc) = &config.run_config {
        let rc = serde_json::to_vec_pretty(rc).context("serializing the bundle run config")?;
        write_new(&tmp, "runner.ext4.json", &rc).context("writing the run-config sidecar")?;
    }
    #[cfg(test)]
    cache.tier().hooks().fire(STAGED_BUNDLE)?;
    let promoting = || format!("promoting {staged} to {bundle}");
    // Another pull is only there by what names another pull lock ([`image::acquire_pull_lock`]):
    // a bundle it finished stays, and nothing is cleared for a staging it took.
    if bundle_present(bundle)? {
        return Ok(());
    }
    if !staged.binds(&tmp).with_context(promoting)? {
        bail!("{staged} was replaced or removed during the pull");
    }
    remove_bundle(bundle).with_context(promoting)?;
    staged.rename(bundle).with_context(promoting)
}

/// The point at which a pull has staged its bundle, in the hooks of its tier.
#[cfg(test)]
const STAGED_BUNDLE: &str = "vk-image.bundle-staged";

/// A bundle being pulled: its directory is removed when this drops, or on a signal that ends the
/// process, unless it was renamed to the bundle by then. The claim on it tells a sweep that the
/// pull lives ([`image::sweep_orphaned_pulls`]), as the pull lock does.
struct Staging<'a> {
    at: &'a Held,
    dir: &'a Dir,
    _claim: vk_fs::LockFile,
    _on_signal: crate::termclean::Registration,
}

impl<'a> Staging<'a> {
    /// The directory open as `dir`, just made by the name `at`.
    fn of(at: &'a Held, dir: &'a Dir) -> Result<Self> {
        let claim = vk_fs::reopen_dir(dir.as_fd()).with_context(|| format!("opening {at}"))?;
        let claim = vk_fs::LockFile::new(claim.into());
        // Refused where the filesystem has no `flock`: the pull lock holds alone.
        let _ = image::flock_nb(&claim);
        Ok(Staging {
            at,
            dir,
            _claim: claim,
            _on_signal: crate::termclean::remove_on_signal(dir.shown(), dir.as_fd()),
        })
    }
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        // Not one put in its place, nor what it was renamed to.
        if self.at.binds(self.dir).unwrap_or(false)
            && let Err(e) = remove_bundle(self.at)
        {
            eprintln!("virtkit: {e:#}");
        }
    }
}

/// Make the file `name` in the open `dir`, for writing.
fn create_new(dir: &Dir, name: &str) -> Result<std::fs::File> {
    let at = dir.at(name);
    at.open_with(Open::new().write().create_new(0o666))
        .with_context(|| format!("creating {at}"))
}

/// Make the file `name` in the open `dir`, holding `bytes`.
fn write_new(dir: &Dir, name: &str, bytes: &[u8]) -> Result<()> {
    std::io::Write::write_all(&mut create_new(dir, name)?, bytes)
        .with_context(|| format!("writing {}", dir.at(name)))
}

/// The directories of the chunk cache at `cache`, a tier's `chunks`, that hold chunks: both
/// codec directories, whose shards this release fills, then the cache itself.
#[cfg(any(test, feature = "test-util"))]
pub fn chunk_cache_dirs(cache: &Path) -> [PathBuf; 3] {
    [
        cache.join("blobs/zstd"),
        cache.join("blobs/sha256"),
        cache.to_path_buf(),
    ]
}

/// The registry tier whose chunk cache a pull into the bundle directory `dir` uses, two levels
/// up: `<state_dir>/registry/` of a bundle at `<name>/<digest>/` in it, the parent of the scratch
/// directory a build stages one in.
fn tier_above(dir: &Path) -> &Path {
    match dir.parent().and_then(Path::parent) {
        Some(up) if up.as_os_str().is_empty() => Path::new("."),
        Some(up) => up,
        None => dir,
    }
}

/// The codec of a chunk received unencoded, and of a legacy flat entry: a frame for a
/// compressed-digest chunk, raw bytes otherwise.
fn received_codec(layer: &OciDescriptor) -> u8 {
    if layer.media_type == CHUNK_MEDIA_TYPE {
        VK_RO_IMG_CODEC_ZSTD
    } else {
        VK_RO_IMG_CODEC_RAW
    }
}

/// Request zstd and verify the descriptor digest. For raw-digest chunks, check the decoded
/// length against the descriptor annotation. For frame digests, unwrap any transfer encoding
/// to recover the named frame. Each retry starts at byte zero.
async fn receive_chunk(
    client: &oci_client::Client,
    image: &OciReference,
    layer: &OciDescriptor,
    len: u64,
    pool: &Arc<ChunkPool>,
) -> Result<chunks::Received> {
    use futures::TryStreamExt;
    check_blob_size(layer, MAX_CHUNK_BLOB)?;
    let frame_digest = layer.media_type == CHUNK_MEDIA_TYPE;
    let what = format!("pulling blob {}", layer.digest);
    with_transfer_retry(&what, || async move {
        let get = Arc::new(ChunkGet::new(layer, frame_digest, len, pool));
        get.scope(async {
            let mut verified = client.pull_blob_stream(image, layer).await?;
            // Drain the stream so oci-client checks the digest before publication.
            while verified.try_next().await?.is_some() {}
            anyhow::Ok(())
        })
        .await?;
        get.take()
            .context("the registry's answer bypassed the chunk transport")
    })
    .await
    .with_context(|| what.clone())
}

/// The codec of the cache directory a received chunk is kept in.
fn stored_codec(layer: &OciDescriptor, received: &chunks::Received) -> u8 {
    if received.zstd {
        VK_RO_IMG_CODEC_ZSTD
    } else {
        received_codec(layer)
    }
}

/// Source and cache shared by one restore's chunk tasks.
struct ChunkSource {
    client: oci_client::Client,
    image: OciReference,
    /// The node's shared chunk cache.
    cache: ChunkCache,
    pool: Arc<ChunkPool>,
}

/// What a restore did with an image's chunks, for its summary line.
#[derive(Default)]
struct RestoreCounts {
    /// Distinct chunks downloaded.
    fetched: usize,
    /// Distinct chunks already in the local cache.
    cached: usize,
    /// Further places in the image that hold a chunk counted above.
    repeated: usize,
}

impl RestoreCounts {
    /// Counts one distinct chunk placed `places` times.
    fn add(&mut self, was_fetched: bool, places: usize) {
        if was_fetched {
            self.fetched += 1;
        } else {
            self.cached += 1;
        }
        self.repeated += places.saturating_sub(1);
    }

    fn total(&self) -> usize {
        self.fetched + self.cached + self.repeated
    }
}

impl std::fmt::Display for RestoreCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} fetched, {} cached", self.fetched, self.cached)?;
        if self.repeated > 0 {
            write!(f, ", {} repeated", self.repeated)?;
        }
        Ok(())
    }
}

/// Group placements by digest and media type so they share a fetch on a cache miss.
/// Groups and their placements retain manifest order.
fn group_chunks(layers: Vec<OciDescriptor>) -> Vec<Vec<OciDescriptor>> {
    let mut groups: Vec<Vec<OciDescriptor>> = Vec::new();
    let mut index = std::collections::HashMap::<_, usize>::new();
    for layer in layers {
        let key = (layer.digest.clone(), layer.media_type.clone());
        match index.get(&key) {
            Some(&i) => groups[i].push(layer),
            None => {
                index.insert(key, groups.len());
                groups.push(vec![layer]);
            }
        }
    }
    groups
}

/// Check that every placement fits in the image and declares the same chunk length.
fn same_length(places: &[OciDescriptor], total_size: u64) -> Result<u64> {
    let mut lengths = places
        .iter()
        .map(|l| chunk_bounds(l, total_size).map(|(_, len)| len));
    let first = lengths.next().context("a chunk with no place")??;
    for len in lengths {
        if len? != first {
            bail!("chunk {} is annotated with two lengths", places[0].digest);
        }
    }
    Ok(first)
}

/// Per-process download locks keyed by chunk cache ([`ChunkCache::id`]) and digest, with a
/// count of holders and waiters. The lock covers retries and cache publication. Waiters
/// recheck the cache.
static FETCHING: std::sync::Mutex<BTreeMap<FetchKey, (Turn, usize)>> =
    std::sync::Mutex::new(BTreeMap::new());

type FetchKey = ((u64, u64), String);

type Turn = Arc<tokio::sync::Mutex<()>>;

/// One holder or waiter counted in [`FETCHING`].
struct Fetching {
    key: FetchKey,
    /// Keeps the cache's identity its own while the key is in use.
    _cache: ChunkCache,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Fetching {
    async fn wait(cache: &ChunkCache, hex: &str) -> Fetching {
        let key = (cache.id(), hex.to_string());
        let turn = {
            let mut fetching = FETCHING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (turn, users) = fetching.entry(key.clone()).or_default();
            *users += 1;
            Arc::clone(turn)
        };
        // Register the guard before awaiting so cancellation releases this task's count.
        let mut fetching = Fetching {
            key,
            _cache: cache.clone(),
            held: None,
        };
        fetching.held = Some(turn.lock_owned().await);
        fetching
    }
}

impl Drop for Fetching {
    fn drop(&mut self) {
        self.held = None;
        let mut fetching = FETCHING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, users)) = fetching.get_mut(&self.key) {
            *users -= 1;
            if *users == 0 {
                fetching.remove(&self.key);
            }
        }
    }
}

/// Run up to [`RESTORE_CONCURRENCY`] chunk tasks on runtime workers so body reads and digest
/// checks can run in parallel. Pass each success to `done` in completion order. On the
/// first error, abort and join the remaining tasks before returning it.
async fn spawn_chunks<T: Send + 'static>(
    tasks: impl IntoIterator<Item = impl Future<Output = Result<T>> + Send + 'static>,
    mut done: impl FnMut(T),
) -> Result<()> {
    let mut tasks = tasks.into_iter();
    let mut running = tokio::task::JoinSet::new();
    let failed = loop {
        while running.len() < RESTORE_CONCURRENCY
            && let Some(task) = tasks.next()
        {
            running.spawn(task);
        }
        let Some(joined) = running.join_next().await else {
            return Ok(());
        };
        match joined.context("a chunk task panicked").and_then(|r| r) {
            Ok(landed) => done(landed),
            Err(e) => break e,
        }
    };
    // Blocking work already underway, including decodes and writes, runs to completion.
    running.abort_all();
    while running.join_next().await.is_some() {}
    Err(failed)
}

/// Return the lazy chunk's codec and whether it was downloaded. A cache hit needs no read.
/// On a miss, require the verified chunk in the cache. Unwrap any outer zstd encoding and
/// verify raw digests over decoded bytes and frame digests over the frame.
async fn ensure_chunk(source: &ChunkSource, layer: &OciDescriptor, len: u64) -> Result<(u8, bool)> {
    let ChunkSource {
        client,
        image,
        cache,
        pool,
    } = source;
    let hex = image::digest_hex(&layer.digest)?;
    if let Some((codec, _)) = cache.find(hex, layer)? {
        return Ok((codec, false));
    }
    let turn = Fetching::wait(cache, hex).await;
    if let Some((codec, _)) = cache.find(hex, layer)? {
        return Ok((codec, false));
    }
    let received = receive_chunk(client, image, layer, len, pool).await?;
    let codec = stored_codec(layer, &received);
    let (cache, name) = (cache.clone(), hex.to_string());
    let stored = tokio::task::spawn_blocking(move || {
        let published = cache.publish(&name, codec, &received.wire);
        drop(turn);
        published
    })
    .await
    .context("a chunk-caching worker panicked")??;
    // Publishing tolerates a failed rename. A lazy view needs the cached file.
    if !stored.is_file().unwrap_or(false) {
        bail!("chunk {} could not be cached at {stored}", layer.digest);
    }
    Ok((codec, true))
}

/// Read a cached chunk, or `None` if it is missing or unreadable.
async fn read_cached(
    source: &ChunkSource,
    hex: &str,
    layer: &OciDescriptor,
) -> Result<Option<(u8, chunks::Lent)>> {
    let Some((codec, chunk)) = source.cache.find(hex, layer)? else {
        return Ok(None);
    };
    let pool = Arc::clone(&source.pool);
    let read = tokio::task::spawn_blocking(move || {
        let file = chunk.open().ok()?;
        chunks::read_opened(&pool, file, &chunk).ok()
    })
    .await
    .context("a chunk-reading worker panicked")?;
    Ok(read.map(|bytes| (codec, bytes)))
}

/// Write a chunk at every manifest offset and report whether it was downloaded.
/// Published chunks already passed digest verification. Fetch if the cache entry is
/// still missing or unreadable after acquiring the download lock.
async fn place_chunk(
    source: &ChunkSource,
    places: Vec<OciDescriptor>,
    total_size: u64,
    out: Arc<std::fs::File>,
    ext4: Arc<str>,
) -> Result<bool> {
    let ChunkSource {
        client,
        image,
        cache,
        pool,
    } = source;
    // Check image bounds before fetching or caching the chunk.
    let len = same_length(&places, total_size)?;
    let layer = &places[0];
    let hex = image::digest_hex(&layer.digest)?.to_string();
    let mut cached = read_cached(source, &hex, layer).await?;
    let mut turn = None;
    if cached.is_none() {
        turn = Some(Fetching::wait(cache, &hex).await);
        cached = read_cached(source, &hex, layer).await?;
        if cached.is_some() {
            turn = None;
        }
    }
    let fetched = cached.is_none();
    let (blob, compressed, keep) = match cached {
        Some((codec, bytes)) => (bytes.into_bytes(), codec == VK_RO_IMG_CODEC_ZSTD, None),
        None => {
            let received = receive_chunk(client, image, layer, len, pool).await?;
            let codec = stored_codec(layer, &received);
            // Reuse the bytes verified against the raw digest, including any decoded frame.
            let (blob, compressed) = if layer.media_type == CHUNK_MEDIA_TYPE {
                (received.wire.clone(), true)
            } else {
                (received.canonical, false)
            };
            (blob, compressed, Some((codec, received.wire)))
        }
    };
    let (pool, cache) = (Arc::clone(pool), cache.clone());
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some((codec, wire)) = keep {
            cache.publish(&hex, codec, &wire)?;
        }
        drop(turn);
        pool.place_each(&places, &blob, compressed, total_size, |offset, raw| {
            write_chunk_sparse(&out, offset, raw)
                .with_context(|| format!("writing a chunk into {ext4}"))
        })
    })
    .await
    .context("a chunk-reassembly worker panicked")??;
    Ok(fetched)
}

/// The most a bundle's config blob may be: a few hundred bytes of JSON in practice.
const MAX_CONFIG_BLOB: u64 = 4 << 20;
/// The most a chunk's blob may be: a chunk is at most [`CDC_MAX`] raw, and zstd never grows
/// one by more than a sliver.
const MAX_CHUNK_BLOB: u64 = 2 * CDC_MAX as u64;
/// The most a bundle's kernel or initrd may be, streamed to its file.
const MAX_BOOT_BLOB: u64 = 1 << 30;

/// Pull a blob fully into memory, refusing one over `max` bytes — declared, or as it
/// arrives. oci-client verifies the bytes against the descriptor digest while streaming, so
/// the returned buffer is digest-checked. The descriptor is the registry's to write, so its
/// size is a claim checked against the bound, never a capacity to allocate.
async fn pull_blob_bytes(
    client: &oci_client::Client,
    image: &OciReference,
    layer: &OciDescriptor,
    max: u64,
) -> Result<Vec<u8>> {
    check_blob_size(layer, max)?;
    with_transfer_retry(&format!("pulling blob {}", layer.digest), || async move {
        let mut buf = Capped::new(Vec::with_capacity(layer.size.max(0) as usize), max);
        client.pull_blob(image, layer, &mut buf).await?;
        Ok::<_, OciDistributionError>(buf.inner)
    })
    .await
    .with_context(|| format!("pulling blob {}", layer.digest))
}

/// Stream a blob into `file` without buffering it whole, enforcing the same `max` byte limit
/// as [`pull_blob_bytes`]. Each attempt truncates and rewinds the file, which is never reopened
/// by path.
pub async fn pull_blob_into(
    client: &oci_client::Client,
    image: &OciReference,
    layer: &OciDescriptor,
    file: &std::fs::File,
    max: u64,
) -> Result<()> {
    check_blob_size(layer, max)?;
    with_transfer_retry(&format!("pulling blob {}", layer.digest), || async move {
        let mut f = tokio::fs::File::from_std(file.try_clone()?);
        f.set_len(0).await?;
        tokio::io::AsyncSeekExt::seek(&mut f, SeekFrom::Start(0)).await?;
        let mut out = Capped::new(f, max);
        client.pull_blob(image, layer, &mut out).await?;
        tokio::io::AsyncWriteExt::flush(&mut out).await?;
        Ok::<_, OciDistributionError>(())
    })
    .await
    .with_context(|| format!("pulling blob {}", layer.digest))
}

fn check_blob_size(layer: &OciDescriptor, max: u64) -> Result<()> {
    if layer.size < 0 || layer.size as u64 > max {
        bail!(
            "blob {} declares {} bytes, over the {max} accepted for it",
            layer.digest,
            layer.size
        );
    }
    Ok(())
}

/// An `AsyncWrite` that fails once more than `max` bytes are written to it: what keeps a
/// blob that streams past its declared size from growing without bound before its digest
/// can be checked.
struct Capped<W> {
    inner: W,
    left: u64,
}

impl<W> Capped<W> {
    fn new(inner: W, max: u64) -> Self {
        Capped { inner, left: max }
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Capped<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.len() as u64 > self.left {
            return std::task::Poll::Ready(Err(std::io::Error::other(
                "blob is larger than accepted",
            )));
        }
        let poll = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &poll {
            self.left -= *n as u64;
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A chunk's `(offset, length)`, refused unless it is from 1 to [`CDC_MAX`] bytes long and lies
/// inside the `total_size` image: the registry writes both the descriptor and the blob.
fn chunk_bounds(layer: &OciDescriptor, total_size: u64) -> Result<(u64, u64)> {
    let (offset, len) = chunk_placement(layer)?;
    if len == 0
        || len > CDC_MAX as u64
        || offset.checked_add(len).is_none_or(|end| end > total_size)
    {
        bail!(
            "chunk {} claims {len} bytes at {offset} of the {total_size}-byte image",
            layer.digest
        );
    }
    Ok((offset, len))
}

/// Refuse the chunks of a `total_size` image unless each is in it ([`chunk_bounds`]) and none
/// overlaps another: a view of them is refused only when it is opened, and an image restored in
/// full would have the bytes of whichever was written last.
fn check_placed(chunks: &[OciDescriptor], total_size: u64) -> Result<()> {
    let mut at = chunks
        .iter()
        .map(|c| chunk_bounds(c, total_size))
        .collect::<Result<Vec<_>>>()?;
    at.sort_unstable();
    if let Some(w) = at.windows(2).find(|w| w[0].0 + w[0].1 > w[1].0) {
        bail!("chunks at {} and {} overlap", w[0].0, w[1].0);
    }
    Ok(())
}

/// How a failed registry request is retried; see [`with_transfer_retry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retry {
    /// A registry answer, or a request that cannot succeed as sent: returned at once.
    Never,
    /// Lost in transit, or the registry not reached: retried until
    /// [`Backoff::transport_budget`].
    Transport,
    /// The registry turning the request away for want of room — a 503 or a 429, or a
    /// connection it closed or reset before answering — retried until [`Backoff::budget`].
    Pressure,
}

/// The delays between attempts.
struct Backoff {
    /// Initial [`Retry::Transport`] delay, doubled after each retry up to `cap`, sampled
    /// from its upper half as `pressure` is.
    transport: Duration,
    /// Time budget for [`Retry::Transport`] retries, from the start of the first failed
    /// attempt, or from the failure of one that connected and ran longer than `long` — a
    /// transfer that streamed a while before it was cut: the first, or up to
    /// [`LONG_RESTARTS`] later ones.
    transport_budget: Duration,
    /// How long an attempt that connected must run for its failure to restart
    /// `transport_budget`.
    long: Duration,
    /// Initial [`Retry::Pressure`] delay, doubled after each retry up to `cap`.
    /// Sample its upper half so rejected processes do not all retry together.
    pressure: Duration,
    cap: Duration,
    /// Time budget for [`Retry::Pressure`] retries, from the first rejected attempt.
    /// Its clock is separate from `transport_budget`, so mixed failures can consume both.
    budget: Duration,
}

/// Limit on restarting [`Backoff::transport_budget`] after long attempts: tolerate a few
/// registry restarts during a long transfer without retrying repeated timeouts forever.
const LONG_RESTARTS: u32 = 3;

/// 1-2 s, 2-4 s, 4-8 s … up to 10-20 s in transit, for up to 90 s: long enough for a
/// registry restarting — refusing connections, or cutting those open — to come back. A
/// registry turning connections away is waited out for up to three minutes: it sheds load
/// in bursts, as the jobs on a host start their pulls together, and a pull that gives up
/// fails the CI job that wanted it. The first delay matches the `Retry-After: 2` vk-registry
/// sends with its 503 (its `Retry-After: 1` while handing over to a release is back-pressure
/// too); the header itself is not read.
///
/// Waiting is the whole of the client's part. Both sides speak HTTP/1.1 only (this reqwest
/// is built without h2, and vk-registry offers only `http/1.1`), so each request in flight
/// is a connection of its own: a pull or push holds up to 16, and a host as many as its
/// jobs pull at once. A host-wide cap across `vk` processes would have to count the idle
/// kept-alive connections the registry counts too, which a slot per request does not see.
const TRANSFER_BACKOFF: Backoff = Backoff {
    transport: Duration::from_secs(2),
    transport_budget: Duration::from_secs(90),
    long: Duration::from_secs(20),
    pressure: Duration::from_secs(2),
    cap: Duration::from_secs(20),
    budget: Duration::from_secs(180),
};

/// How long a registry is marked down after spending [`Backoff::transport_budget`] without
/// connecting. Further connection failures return without retrying, so a build with an
/// unreachable cache registry falls back to building locally after one budget rather than
/// one per cache check. Accepted connections closed unanswered are back-pressure and never
/// mark the registry down.
const DOWN_FOR: Duration = Duration::from_secs(60);

/// Registries marked down, keyed by `scheme://host:port`, with the time each was marked.
static DOWN: std::sync::Mutex<BTreeMap<String, std::time::Instant>> =
    std::sync::Mutex::new(BTreeMap::new());

/// How long ago `authority` was taken for down, if within [`DOWN_FOR`].
fn down_since(authority: &str) -> Option<Duration> {
    let down = DOWN.lock().unwrap_or_else(|e| e.into_inner());
    down.get(authority)
        .map(|t| t.elapsed())
        .filter(|ago| *ago < DOWN_FOR)
}

/// Clear `authority`'s down state after a response or a failure on a connected request.
fn mark_up(authority: &str) {
    DOWN.lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(authority);
}

/// Take `authority` for down from now, forgetting those that expired.
fn mark_down(authority: String) {
    let mut down = DOWN.lock().unwrap_or_else(|e| e.into_inner());
    down.retain(|_, t| t.elapsed() < DOWN_FOR);
    down.insert(authority, std::time::Instant::now());
}

/// Retry a registry request on transport failures and on the registry's back-pressure.
///
/// Every request the registry gets is safe to make twice: a pull is a GET of
/// content-addressed bytes, verified against their digest on arrival; a push puts a blob
/// under its own digest or a manifest under its tag; an existence check is a HEAD. What
/// gets retried is the connection not being made, timing out, or dying under the request
/// or the response: on a lossy path a registry's send stalls in RTO backoff and reqwest's
/// default 30 s `TCP_USER_TIMEOUT` can abort the socket mid-body. A fresh connection can
/// complete the transfer.
/// A registry turning requests away — answering 503 or 429, as vk-registry does past its
/// per-client connection cap, or closing new connections — is retried for longer (see
/// [`TRANSFER_BACKOFF`]). A registry not reached for a whole budget is not waited for again
/// for [`DOWN_FOR`]. Any other registry *answer* — not found, unauthorized, a digest
/// that does not match — comes back at once: repeating it would only hide it for a few
/// seconds.
async fn with_transfer_retry<T, E, F, Fut>(what: &str, attempt: F) -> std::result::Result<T, E>
where
    E: Transport + std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
{
    retry_transfer(what, &TRANSFER_BACKOFF, attempt).await
}

/// [`with_transfer_retry`] for callers outside this module with `anyhow` errors.
/// The reqwest or oci-client error in the chain determines retries; without either,
/// as with `bail!`, the error is final.
pub async fn with_anyhow_retry<T, F, Fut>(what: &str, attempt: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    with_transfer_retry(what, attempt).await
}

/// [`with_transfer_retry`] for callers outside this module that send their own requests.
/// Retry 503 and 429 responses as back-pressure. When the budget is exhausted, return
/// the last response unchanged for the caller to forward.
pub async fn with_request_retry<F, Fut>(
    what: &str,
    attempt: F,
) -> reqwest::Result<reqwest::Response>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = reqwest::Result<reqwest::Response>>,
{
    request_retry(what, &TRANSFER_BACKOFF, attempt).await
}

/// [`with_request_retry`] with explicit delays, shorter in tests.
async fn request_retry<F, Fut>(
    what: &str,
    backoff: &Backoff,
    mut attempt: F,
) -> reqwest::Result<reqwest::Response>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = reqwest::Result<reqwest::Response>>,
{
    let tried = retry_transfer(what, backoff, || {
        let sent = attempt();
        async move {
            match sent.await {
                Ok(resp) if status_retry(resp.status().as_u16()) == Retry::Pressure => {
                    Err(Unanswered::TurnedAway(resp))
                }
                Ok(resp) => Ok(resp),
                Err(e) => Err(Unanswered::Failed(e)),
            }
        }
    })
    .await;
    match tried {
        Ok(resp) | Err(Unanswered::TurnedAway(resp)) => Ok(resp),
        Err(Unanswered::Failed(e)) => Err(e),
    }
}

/// A failed or refused attempt from [`request_retry`]. Keep refusal responses so the last
/// can be returned unchanged when the retry budget is exhausted.
enum Unanswered {
    Failed(reqwest::Error),
    TurnedAway(reqwest::Response),
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unanswered::Failed(e) => write!(f, "{e:#}"),
            Unanswered::TurnedAway(resp) => write!(f, "the registry answered {}", resp.status()),
        }
    }
}

impl Transport for Unanswered {
    fn retry(&self) -> Retry {
        match self {
            Unanswered::Failed(e) => e.retry(),
            Unanswered::TurnedAway(_) => Retry::Pressure,
        }
    }

    fn reqwest(&self) -> Option<&reqwest::Error> {
        match self {
            Unanswered::Failed(e) => Some(e),
            Unanswered::TurnedAway(_) => None,
        }
    }

    fn connected(&self) -> bool {
        match self {
            Unanswered::Failed(e) => e.connected(),
            Unanswered::TurnedAway(_) => true,
        }
    }

    fn authority(&self) -> Option<String> {
        match self {
            Unanswered::Failed(e) => e.authority(),
            Unanswered::TurnedAway(resp) => authority_of(resp.url()),
        }
    }
}

/// Whether [`with_transfer_retry`] retries `e`: a connection not made, cut or turned away,
/// for a caller outside this module that resumes a transfer itself.
pub fn transfer_retried(e: &reqwest::Error) -> bool {
    e.retried()
}

/// [`with_transfer_retry`] with explicit delays, shorter in tests.
async fn retry_transfer<T, E, F, Fut>(
    what: &str,
    backoff: &Backoff,
    mut attempt: F,
) -> std::result::Result<T, E>
where
    E: Transport + std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
{
    use tokio::time::Instant;
    // When each kind of failure started being retried; `failing` restarts after a long
    // attempt, `first_failure` does not.
    let (mut failing, mut turned_away) = (None::<Instant>, None::<Instant>);
    let mut first_failure = None::<Instant>;
    // Whether an attempt connected, and where the request went, known from a failure.
    let mut reached = false;
    let mut went = None::<String>;
    let mut restarts = 0;
    let mut pause = backoff.transport;
    let mut pressure = backoff.pressure;
    let mut waiting = false;
    loop {
        let began = Instant::now();
        let e = match attempt().await {
            Ok(v) => {
                if let Some(a) = &went {
                    mark_up(a);
                }
                return Ok(v);
            }
            Err(e) => e,
        };
        let authority = e.authority();
        if went.is_none() {
            went.clone_from(&authority);
        }
        match e.retry() {
            Retry::Transport => {
                let first = *first_failure.get_or_insert(began);
                reached |= e.connected();
                if e.connected()
                    && let Some(a) = &authority
                {
                    mark_up(a);
                }
                if failing.is_none()
                    && !e.connected()
                    && let Some(a) = &authority
                    && let Some(ago) = down_since(a)
                {
                    eprintln!(
                        "virtkit: registry: {what}: {e:#}; {a} was found unreachable {}s ago, \
                         not retrying",
                        ago.as_secs()
                    );
                    return Err(e);
                }
                let ran_long = e.connected() && began.elapsed() > backoff.long;
                // A long connected attempt gets a fresh budget on failure. The first such
                // failure starts the budget without counting as a restart.
                let restart = failing.is_some() && ran_long && restarts < LONG_RESTARTS;
                if restart {
                    (restarts, pause) = (restarts + 1, backoff.transport);
                }
                let since = match failing {
                    Some(since) if !restart => since,
                    _ => {
                        let since = if ran_long { Instant::now() } else { began };
                        failing = Some(since);
                        let cut = if ran_long {
                            format!(" after {}s", began.elapsed().as_secs())
                        } else {
                            String::new()
                        };
                        eprintln!(
                            "virtkit: registry: {what}: {e:#}{cut}; retrying with backoff for up \
                             to {}s",
                            backoff.transport_budget.as_secs()
                        );
                        since
                    }
                };
                let delay = jitter(pause);
                if since.elapsed() + delay > backoff.transport_budget {
                    eprintln!(
                        "virtkit: registry: {what}: still failing after {}s: {e:#}",
                        first.elapsed().as_secs()
                    );
                    if !reached && let Some(a) = authority {
                        mark_down(a);
                    }
                    return Err(e);
                }
                tokio::time::sleep(delay).await;
                pause = (pause * 2).min(backoff.cap);
            }
            Retry::Pressure => {
                // Turned away is answered: the registry is up.
                reached = true;
                if let Some(a) = &authority {
                    mark_up(a);
                }
                let since = *turned_away.get_or_insert(began);
                let delay = jitter(pressure);
                if since.elapsed() + delay > backoff.budget {
                    eprintln!(
                        "virtkit: registry: {what}: still turned away after {}s: {e:#}",
                        since.elapsed().as_secs()
                    );
                    return Err(e);
                }
                if !waiting {
                    waiting = true;
                    note_pressure(what, &e, backoff.budget);
                }
                tokio::time::sleep(delay).await;
                pressure = (pressure * 2).min(backoff.cap);
            }
            _ => return Err(e),
        }
    }
}

/// Say that the registry is turning a request away, once for that request and at most once
/// every [`PRESSURE_NOTE_EVERY`] for the whole process: a pull fetches many blobs at once,
/// and a registry that turns one away turns its neighbours away too.
fn note_pressure(what: &str, e: &dyn std::fmt::Display, budget: Duration) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| t.elapsed() < PRESSURE_NOTE_EVERY) {
        return;
    }
    *last = Some(std::time::Instant::now());
    eprintln!(
        "virtkit: registry: {what}: the registry is turning requests away ({e:#}); retrying \
         with backoff for up to {}s",
        budget.as_secs()
    );
}

const PRESSURE_NOTE_EVERY: Duration = Duration::from_secs(10);

/// `d` scaled by a random factor in [0.5, 1).
fn jitter(d: Duration) -> Duration {
    use std::hash::BuildHasher;
    // A fresh `RandomState` is randomly keyed, which is all the randomness a delay needs.
    let r = std::collections::hash_map::RandomState::new().hash_one(0u8);
    d.mul_f64(0.5 + (r >> 11) as f64 / (1u64 << 54) as f64)
}

/// [`Retry::Pressure`] for the statuses a registry turns a request away with.
///
/// oci-client reads a 4xx with an OCI error body as a `RegistryError` that drops the status,
/// so a 429 is seen there only by its `TOOMANYREQUESTS` code; any other code is final.
fn status_retry(status: u16) -> Retry {
    if matches!(status, 429 | 503) {
        Retry::Pressure
    } else {
        Retry::Never
    }
}

/// Convert back-pressure statuses to errors classified by [`Transport`], for callers
/// that inspect statuses directly instead of using `error_for_status`.
pub fn turned_away(resp: reqwest::Response) -> reqwest::Result<reqwest::Response> {
    match status_retry(resp.status().as_u16()) {
        Retry::Pressure => resp.error_for_status(),
        _ => Ok(resp),
    }
}

/// `url`'s `scheme://host:port`, by which a registry is noted down or up.
fn authority_of(url: &reqwest::Url) -> Option<String> {
    Some(format!(
        "{}://{}:{}",
        url.scheme(),
        url.host_str()?,
        url.port_or_known_default()?
    ))
}

/// Classify failures for [`with_transfer_retry`].
trait Transport {
    fn retry(&self) -> Retry;

    /// The reqwest error under this one, if any.
    fn reqwest(&self) -> Option<&reqwest::Error> {
        None
    }

    /// Whether the failed attempt had connected: false for a connection not made, and for
    /// a failure that does not say. A total timeout that fires while connecting reads as
    /// connected.
    fn connected(&self) -> bool {
        self.reqwest().is_some_and(|e| !e.is_connect())
    }

    /// The `scheme://host:port` the failed request went to, when the failure says.
    fn authority(&self) -> Option<String> {
        authority_of(self.reqwest()?.url()?)
    }

    /// Whether the failure is retried at all.
    fn retried(&self) -> bool {
        self.retry() != Retry::Never
    }
}

/// Retry connection failures, timeouts, unanswered requests and truncated bodies.
/// The latter two wrap kernel or hyper errors: `ETIMEDOUT`, `ECONNRESET`, or
/// "connection closed". Parse errors are final: invalid JSON (serde), invalid HTTP
/// or requests hyper refuses to send (hyper parse/user errors, also from `send()`),
/// and malformed chunk framing (`InvalidInput`/`InvalidData` under a body error).
///
/// Back-pressure is a 503 or 429, or a connection the registry closed or reset before
/// answering: during the TLS handshake (an EOF or a reset under a connect error) or with
/// the request sent and no response begun. A refused connection is not — nothing is
/// listening — and neither is a body cut short, which is the lossy path above. An idle
/// pooled connection the registry closes as a request goes out on it reads as back-pressure
/// too, and is retried all the same.
///
/// A certificate the TLS client rejects is final: the next attempt is presented the same one.
impl Transport for reqwest::Error {
    fn reqwest(&self) -> Option<&reqwest::Error> {
        Some(self)
    }

    fn retry(&self) -> Retry {
        use std::io::ErrorKind;
        if let Some(status) = self.status() {
            return status_retry(status.as_u16());
        }
        let (mut parse, mut transport, mut closed) = (false, false, false);
        let mut source = std::error::Error::source(self);
        while let Some(cause) = source {
            if let Some(e) = cause.downcast_ref::<hyper::Error>() {
                parse |= e.is_parse() || e.is_user();
                closed |= e.is_incomplete_message();
                transport = true;
            }
            let mut io = cause.downcast_ref::<std::io::Error>();
            while let Some(e) = io {
                match e.kind() {
                    ErrorKind::InvalidInput | ErrorKind::InvalidData => parse = true,
                    ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe => closed = true,
                    // A TLS handshake the peer hung up on; elsewhere, a body cut short.
                    ErrorKind::UnexpectedEof => closed |= self.is_connect(),
                    _ => {}
                }
                transport = true;
                // A certificate the TLS client rejects, which tokio-rustls wraps in an
                // `io::Error`, is presented again on the next attempt. An expired or
                // not-yet-valid one is too, so a host whose clock is off fails at once.
                if matches!(
                    e.get_ref()
                        .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
                    Some(rustls::Error::InvalidCertificate(_))
                ) {
                    return Retry::Never;
                }
                // `source` skips the error an `io::Error` wraps, as hyper-util's connect error
                // wraps tokio-rustls's handshake EOF.
                io = e
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<std::io::Error>());
            }
            source = cause.source();
        }
        if self.is_timeout() {
            Retry::Transport
        } else if self.is_connect() {
            // Retry connection failures regardless of cause, except certificates rejected above.
            if closed {
                Retry::Pressure
            } else {
                Retry::Transport
            }
        } else if parse {
            Retry::Never
        } else if closed && self.is_request() {
            Retry::Pressure
        } else if transport || self.is_request() {
            Retry::Transport
        } else {
            Retry::Never
        }
    }
}

impl Transport for OciDistributionError {
    fn reqwest(&self) -> Option<&reqwest::Error> {
        match self {
            OciDistributionError::RequestError(e) => Some(e),
            _ => None,
        }
    }

    fn retry(&self) -> Retry {
        match self {
            OciDistributionError::RequestError(e) => e.retry(),
            OciDistributionError::ServerError { code, .. } => status_retry(*code),
            OciDistributionError::RegistryError { envelope, .. }
                if envelope
                    .errors
                    .iter()
                    .any(|e| e.code == OciErrorCode::Toomanyrequests) =>
            {
                Retry::Pressure
            }
            _ => Retry::Never,
        }
    }
}

/// Transparent-zstd pushes wrap reqwest errors in context. Also check OCI errors:
/// their transparent `RequestError` wrapper omits reqwest's node from the source chain.
impl Transport for anyhow::Error {
    fn reqwest(&self) -> Option<&reqwest::Error> {
        self.chain().find_map(|e| {
            e.downcast_ref::<OciDistributionError>()
                .and_then(Transport::reqwest)
                .or_else(|| e.downcast_ref::<reqwest::Error>())
        })
    }

    fn retry(&self) -> Retry {
        self.chain()
            .map(|e| {
                if let Some(e) = e.downcast_ref::<OciDistributionError>() {
                    e.retry()
                } else if let Some(e) = e.downcast_ref::<reqwest::Error>() {
                    e.retry()
                } else {
                    Retry::Never
                }
            })
            .find(|r| *r != Retry::Never)
            .unwrap_or(Retry::Never)
    }
}

/// Authenticate `ops` on `image`'s repository before its first request, with retries.
///
/// oci-client first probes with an anonymous `GET /v2/`. If the probe fails, it sends the
/// request anonymously and gets a final 401. `Client::auth` exposes probe failures and
/// caches successful authentication. A 503 without a challenge returns success but caches
/// nothing: the next request probes again and goes out anonymously only if that probe
/// is also rejected.
///
/// Return retryable failures when retries run out: the request would reach the same
/// registry. Leave other failures, such as a token endpoint's refusal, to the request,
/// matching oci-client.
async fn authenticate(
    client: &oci_client::Client,
    image: &OciReference,
    auth: &RegistryAuth,
    ops: &[RegistryOperation],
) -> oci_client::errors::Result<()> {
    let what = format!("authenticating to {}", image.resolve_registry());
    for &op in ops {
        match with_transfer_retry(&what, || client.auth(image, auth, op)).await {
            Err(e) if e.retried() => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Pull `image`'s manifest with transport retries, authenticating first to retry a token
/// registry's probe. oci-client drops a failed probe and sends the request anonymously,
/// which the registry answers 401.
pub async fn pull_image_manifest(
    client: &oci_client::Client,
    image: &OciReference,
    auth: &RegistryAuth,
) -> oci_client::errors::Result<(OciImageManifest, String)> {
    authenticate(client, image, auth, &[RegistryOperation::Pull]).await?;
    with_transfer_retry(&format!("pulling the manifest of {image}"), || {
        client.pull_image_manifest(image, auth)
    })
    .await
}

/// [`pull_image_manifest`] with the image's config: the manifest, its digest and the config
/// JSON.
pub async fn pull_manifest_and_config(
    client: &oci_client::Client,
    image: &OciReference,
    auth: &RegistryAuth,
) -> oci_client::errors::Result<(OciImageManifest, String, String)> {
    authenticate(client, image, auth, &[RegistryOperation::Pull]).await?;
    with_transfer_retry(&format!("pulling the config of {image}"), || {
        client.pull_manifest_and_config(image, auth)
    })
    .await
}

/// Check blob existence with transport retries.
async fn blob_exists(
    client: &oci_client::Client,
    image: &OciReference,
    digest: &str,
) -> oci_client::errors::Result<bool> {
    with_transfer_retry(&format!("checking for blob {digest}"), || {
        client.blob_exists(image, digest)
    })
    .await
}

/// Push a blob with transport retries; `Bytes` shares the buffer across attempts.
async fn push_blob(
    client: &oci_client::Client,
    image: &OciReference,
    data: bytes::Bytes,
    digest: &str,
) -> oci_client::errors::Result<String> {
    let data = &data;
    with_transfer_retry(&format!("pushing blob {digest}"), || {
        client.push_blob(image, data.clone(), digest)
    })
    .await
}

/// [`authenticate`] for a pull, then [`manifest_digest`]: how most pulls begin.
async fn resolve_digest(
    client: &oci_client::Client,
    image: &OciReference,
    auth: &RegistryAuth,
) -> oci_client::errors::Result<String> {
    authenticate(client, image, auth, &[RegistryOperation::Pull]).await?;
    manifest_digest(client, image, auth).await
}

/// `fetch_manifest_digest`, retried like every other pull. Some callers read a failure
/// as "the registry does not have it" — the right reading of a 404, and the wrong one
/// of a connection that was not made, which would otherwise turn into a rebuild of
/// what the registry holds.
async fn manifest_digest(
    client: &oci_client::Client,
    image: &OciReference,
    auth: &RegistryAuth,
) -> oci_client::errors::Result<String> {
    with_transfer_retry(&format!("resolving {image}"), || {
        client.fetch_manifest_digest(image, auth)
    })
    .await
}

/// Write a decompressed chunk into the rootfs at `offset`, preserving sparsity: an
/// all-zero chunk is skipped so the file keeps the hole `set_len` left there. CDC
/// tiles the whole file (chunks are contiguous, no gaps), so a zero region surfaces
/// as all-zero chunks — without this skip they'd be written back as real zeros and
/// densify the cached ext4 (a 16 GiB sparse image would land as 16 GiB on disk).
///
/// A positioned write (`pwrite`, no shared file cursor), so parallel reassembly
/// workers can each fill their own chunk's disjoint slot concurrently.
fn write_chunk_sparse(out: &std::fs::File, offset: u64, raw: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    if raw.iter().all(|&b| b == 0) {
        return Ok(());
    }
    out.write_all_at(raw, offset)
}

/// Reassemble a bundle's chunks into their (disjoint) slots in parallel: each worker
/// claims the next layer and runs `place` on it, which decompresses the chunk and
/// writes it at its offset. The per-chunk zstd decode is the bottleneck, so this
/// scales with cores, up to [`chunk_workers`]'s cap. Returns the first worker error, if any.
fn reassemble_parallel<F>(layers: &[OciDescriptor], place: F) -> Result<()>
where
    F: Fn(&OciDescriptor) -> Result<()> + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
    let workers = chunk_workers(layers.len());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= layers.len() {
                        break;
                    }
                    if let Err(e) = place(&layers[i]) {
                        let mut slot = err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(e);
                        }
                        // stop the other workers from starting new chunks.
                        next.store(layers.len(), Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    });
    match err.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// A chunk descriptor's (offset, length) inside runner.ext4, from its annotations.
fn chunk_placement(layer: &OciDescriptor) -> Result<(u64, u64)> {
    let ann = layer
        .annotations
        .as_ref()
        .with_context(|| format!("chunk {} has no annotations", layer.digest))?;
    let parse = |key: &str| -> Result<u64> {
        ann.get(key)
            .with_context(|| format!("chunk {} missing annotation {key}", layer.digest))?
            .parse()
            .with_context(|| format!("chunk {} has a non-numeric {key}", layer.digest))
    };
    Ok((parse(ANN_OFFSET)?, parse(ANN_LENGTH)?))
}

/// A cached bundle is present and usable: runner.ext4 plus the boot marker (which
/// also records how to boot it). Nothing there is no bundle; a failed look is an error.
fn bundle_present(bundle: &Held) -> Result<bool> {
    for file in ["runner.ext4", "boot.kind"] {
        let at = bundle.dir().at(bundle.name()).join(file);
        if !at.is_file().with_context(|| format!("looking at {at}"))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
    }
    s
}

/// Probe `GET /v2/` for the [`TRANSPARENT_ZSTD_HEADER`] a cooperating `regserve`
/// advertises. Failures (an unsupported registry, TLS errors, a missing CA) return
/// `false`, falling back to compressed digests. Retry transport failures and back-pressure
/// first: a dropped connection or a 503 would otherwise switch this build's chunk digests and
/// lose registry deduplication.
/// Only called in auto mode (`transparent_zstd` unset). Send configured Basic or bearer
/// credentials because authenticated vk-registry challenges `/v2/` like other paths;
/// an anonymous probe would misread the 401 as lack of support.
async fn detect_transparent_zstd(rg: &Registry, image: &OciReference) -> bool {
    let Ok(http) = http_client(rg) else {
        return false;
    };
    let scheme = if rg.insecure { "http" } else { "https" };
    let registry = image.resolve_registry();
    let url = format!("{scheme}://{registry}/v2/");
    let cred = cred(rg).ok();
    with_transfer_retry(&format!("probing {registry} for transparent zstd"), || {
        let mut req = http.get(&url);
        if let Some(c) = &cred {
            req = c.apply(req);
        }
        async move {
            match req.send().await.and_then(turned_away) {
                Ok(resp) => Ok(resp.headers().contains_key(TRANSPARENT_ZSTD_HEADER)),
                Err(e) if e.retried() => Err(e),
                Err(_) => Ok(false),
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// Why a registry refused a request: the first error in the body of its answer.
#[derive(serde::Deserialize)]
pub(crate) struct Refusal {
    #[serde(default)]
    pub code: String,
    pub message: String,
}

impl Refusal {
    /// `None` if the body gives no reason.
    pub async fn of(resp: reqwest::Response) -> Option<Refusal> {
        #[derive(serde::Deserialize)]
        struct Body {
            errors: Vec<Refusal>,
        }
        resp.json::<Body>().await.ok()?.errors.into_iter().next()
    }
}

/// Receive the share whose token is `token` for the pipeline of the job whose credential is in
/// `rg`, and return the names of the received images. Repeating it is safe. If the registry refuses
/// the share, the error gives its reason. Two answers are not errors, and give no name:
/// - the pipeline received the share, but the images or the files have expired since;
/// - the registry answers 404: it is older than 0.143, for example after a rollback, or it has no
///   artifact store. The pipeline's own images can still be used.
pub fn receive_share(rg: &Registry, token: &str) -> Result<Vec<String>> {
    use vk_registry::artifacts::shares::{EXPIRED, HEADER, RECEIVE_PATH};
    #[derive(serde::Deserialize)]
    struct Received {
        images: Vec<String>,
    }
    let mut value =
        reqwest::header::HeaderValue::from_str(token).context("the share token is malformed")?;
    value.set_sensitive(true);
    let base = lock_base(rg).context("images can be shared only through a remote [registry]")?;
    let (http, auth) = (http_client(rg)?, cred(rg)?);
    block_on(async {
        let resp = with_transfer_retry("receiving the images shared with the pipeline", || {
            let req = (auth.apply(http.post(format!("{base}{RECEIVE_PATH}"))))
                .header(HEADER, value.clone());
            async move { req.send().await.and_then(turned_away) }
        })
        .await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp.json::<Received>().await?.images);
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            eprintln!(
                "virtkit: warning: VK_SHARE_TOKEN is set, but the registry {base} cannot receive \
                 shares: jobs cannot use the shared images. The registry needs vk-registry 0.143 \
                 or later, with an artifact store"
            );
            return Ok(Vec::new());
        }
        match Refusal::of(resp).await {
            Some(why) if why.code == EXPIRED => Ok(Vec::new()),
            Some(why) => bail!("the registry refused the share ({status}): {}", why.message),
            None => bail!("the registry refused the share: {status}"),
        }
    })
}

/// Direct registry requests use rustls and the registry's optional PEM CA. The
/// transparent-zstd blob push needs this client to set `Content-Encoding` per request.
pub fn http_client(rg: &Registry) -> Result<reqwest::Client> {
    http_client_builder(rg)?
        .build()
        .context("building the registry HTTP client")
}

/// [`http_client`]'s builder, for a caller that adds settings of its own (timeouts).
pub fn http_client_builder(rg: &Registry) -> Result<reqwest::ClientBuilder> {
    let mut b = reqwest::Client::builder();
    if let Some(ca) = &rg.ca_file {
        let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        let certs =
            ca_certs(&pem).with_context(|| format!("parsing the registry CA {}", ca.display()))?;
        b = b.tls_certs_merge(certs);
    }
    Ok(b)
}

/// Read a PEM CA bundle. Reject bundles without a certificate to prevent fallback
/// to system roots.
pub fn ca_certs(pem: &[u8]) -> Result<Vec<reqwest::Certificate>> {
    let certs = reqwest::Certificate::from_pem_bundle(pem)?;
    if certs.is_empty() {
        bail!("it holds no certificate");
    }
    Ok(certs)
}

// ---- build-once lock (client of the vk-registry /lock API, or a local store's host lock) ----

/// Lease TTL requested for a build-once lock; renewed by the heartbeat below.
const BUILD_LOCK_TTL: Duration = Duration::from_secs(30);
/// How long an acquire blocks for a peer to finish before giving up (then we build
/// uncoordinated rather than stall the build forever).
const BUILD_LOCK_WAIT: Duration = Duration::from_secs(3600);

/// The base URL (`scheme://authority`) of a remote vk-registry's lock endpoint, or
/// `None` for a local filesystem store (no server) — the authority is the repo
/// prefix up to its first `/`, scheme from `insecure`.
fn lock_base(rg: &Registry) -> Option<String> {
    if rg.local_root().is_some() {
        return None;
    }
    let repo = rg
        .repo
        .strip_prefix("http://")
        .or_else(|| rg.repo.strip_prefix("https://"))
        .unwrap_or(&rg.repo);
    let authority = repo.split('/').next().unwrap_or(repo);
    let scheme = if rg.insecure { "http" } else { "https" };
    Some(format!("{scheme}://{authority}"))
}

/// A held build-once lock. One of a registry renews its lease on a background heartbeat
/// until dropped; `Drop` stops the heartbeat and releases the lock (best-effort). One of a
/// local store is held by this process, and let go when dropped or when the process ends,
/// once no child still holds a copy of its socket.
pub struct BuildLock {
    inner: Option<BuildLockInner>,
    _local: Option<vk_registry::hostlock::Held>,
}

struct BuildLockInner {
    locks: Arc<Locks>,
    held: vk_registry::Held,
    /// `(stopped, condvar)`: a Condvar (not a bare flag) so `Drop` wakes the heartbeat out
    /// of its wait at once instead of blocking a whole renew interval on `join`.
    stop: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    heartbeat: Option<std::thread::JoinHandle<()>>,
}

/// A registry's `/lock/` API, reached with the credential [`credential`] gives at each request,
/// so a lease held across a renewal of the node's token is renewed and released with the new
/// one.
struct Locks {
    rg: Registry,
    base: String,
    http: reqwest::Client,
}

impl Locks {
    /// A client with the credential the registry takes now; `None` when there is none to be
    /// had (the node's token expired, an unreadable credential file).
    fn client(&self) -> Option<vk_registry::LockClient> {
        let auth = cred(&self.rg).ok()?.client_auth();
        Some(vk_registry::LockClient::new(
            self.base.clone(),
            auth,
            self.http.clone(),
        ))
    }
}

/// One acquire attempt on `key`, long-polling up to `wait` for a holder to let go
/// (`Duration::ZERO` does not wait for one, though a busy registry's 503 is still waited out
/// for up to 30 s). `None` if the wait elapsed with the key still held, or on any transport
/// error — the caller treats both as "not acquired".
fn acquire_once(
    locks: &Locks,
    key: &str,
    holder: &str,
    wait: Duration,
) -> Option<vk_registry::Held> {
    let client = locks.client()?;
    let key = key.to_string();
    let holder = holder.to_string();
    block_on(async move { client.acquire(&key, BUILD_LOCK_TTL, wait, &holder).await })
        .ok()
        .flatten()
}

/// Acquire a build-once lock on `key` against the cache registry `rg`, so peers building
/// the same content-key don't duplicate the work: the runners of a remote registry, or the
/// processes of this host building into the same local store. Returns `None` if
/// acquisition fails/times out — the caller then builds uncoordinated. Blocks until
/// acquired or [`BUILD_LOCK_WAIT`].
///
/// The lock records this job's identity (`vk_host::jobid::job_identity`) as the holder, so a
/// peer waiting on the same key can name who owns the build. When the first (non-blocking)
/// attempt finds the key already held, `on_wait` is called once with that holder's identity
/// before parking — the caller uses it to show a "waiting for a concurrent build" message.
/// With a local store it is called once a holder is connected to, which a wait that fails
/// early may never see.
pub fn build_lock(rg: &Registry, key: &str, on_wait: &mut dyn FnMut(&str)) -> Option<BuildLock> {
    build_lock_waiting(rg, key, BUILD_LOCK_WAIT, on_wait)
}

/// [`build_lock`], blocking up to `wait` rather than [`BUILD_LOCK_WAIT`]: for work that can
/// outlast it, as a Windows install does.
pub fn build_lock_waiting(
    rg: &Registry,
    key: &str,
    wait: Duration,
    on_wait: &mut dyn FnMut(&str),
) -> Option<BuildLock> {
    if let Some(root) = rg.local_root() {
        let held = local_build_lock(&root, key, wait, LOCAL_LOCK_POLL, on_wait)?;
        return Some(BuildLock {
            inner: None,
            _local: Some(held),
        });
    }
    // Authenticate the lock API with the cache registry's credentials — the /lock/ endpoint
    // is gated like every other path, so a tokenless client 401s against an auth-gated
    // registry (no fleet-wide build-once serialization).
    let locks = Arc::new(Locks {
        rg: rg.clone(),
        base: lock_base(rg)?,
        http: http_client(rg).ok()?,
    });
    let identity = vk_host::jobid::job_identity();

    // Try once without blocking; on contention, name the holder before we park on the wait.
    let held = match acquire_once(&locks, key, &identity, Duration::ZERO) {
        Some(h) => h,
        None => {
            let who = match locks.client() {
                Some(client) => block_on(async move { client.holder(key).await }),
                None => None,
            };
            on_wait(who.as_deref().unwrap_or("another runner"));
            acquire_once(&locks, key, &identity, wait)?
        }
    };

    // heartbeat: renew the lease on its own thread + runtime until stopped. The stop signal
    // is a Condvar so Drop wakes the wait immediately rather than blocking `join` for up to
    // a full renew interval.
    let stop = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let hb_locks = locks.clone();
    let hb_stop = stop.clone();
    let hb_held = vk_registry::Held {
        name: held.name.clone(),
        owner: held.owner.clone(),
    };
    let heartbeat = std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let (lock, cvar) = &*hb_stop;
        loop {
            let mut stopped = lock.lock().unwrap();
            if !*stopped {
                // wait up to a third of the TTL, or until Drop signals stop.
                let (g, _) = cvar.wait_timeout(stopped, BUILD_LOCK_TTL / 3).unwrap();
                stopped = g;
            }
            if *stopped {
                break;
            }
            drop(stopped);
            // Best-effort: a lost lease (renew returns Ok(false)/Err — e.g. a pause exceeded
            // the TTL and a peer reacquired) just means the build proceeds uncoordinated;
            // correctness is unaffected, only cross-runner dedup. Not surfaced here to keep
            // the live build dashboard's terminal clean.
            //
            // A renew waits out a busy registry for up to half the TTL, and `Drop` joins this
            // thread: give it up as soon as the stop is signalled.
            let stopping = async {
                while !*lock.lock().unwrap() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            let Some(client) = hb_locks.client() else {
                continue;
            };
            rt.block_on(async {
                tokio::select! {
                    _ = client.renew(&hb_held, BUILD_LOCK_TTL) => {}
                    () = stopping => {}
                }
            });
        }
    });

    Some(BuildLock {
        inner: Some(BuildLockInner {
            locks,
            held,
            stop,
            heartbeat: Some(heartbeat),
        }),
        _local: None,
    })
}

/// How often a build waiting for a local store's lock tries it again.
const LOCAL_LOCK_POLL: Duration = Duration::from_millis(200);

/// Take lock `key` of the local store at `root` among the processes of this host, as a
/// lock manager sharing that store's locks takes it for its clients
/// ([`vk_registry::lock::LockManager::host_shared`]). Retry after at most `poll`, for up to
/// `wait`, calling `on_wait` at most once: with what the first holder connected to says it
/// is, `another process` if it says nothing. `None` when the wait runs out; when the name
/// is bound by another user's process, or three queries in a row cannot connect to it, as
/// neither would be seen to let it go; or when the lock cannot be taken at all.
fn local_build_lock(
    root: &Path,
    key: &str,
    wait: Duration,
    poll: Duration,
    on_wait: &mut dyn FnMut(&str),
) -> Option<vk_registry::hostlock::Held> {
    use vk_registry::hostlock;
    let addr = vk_registry::lock::HostLocks::new(root)
        .and_then(|locks| locks.addr(key))
        .ok()?;
    let identity = vk_host::jobid::job_identity();
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    let deadline = std::time::Instant::now() + wait;
    let mut told = false;
    let mut polls: u32 = 0;
    // Queries in a row that could not connect while the name stays bound.
    let mut unanswered: u32 = 0;
    loop {
        if let Some(held) = hostlock::try_acquire(&addr, &identity).ok()? {
            return Some(held);
        }
        // Asked until a holder is connected to, then every 25 polls (5 s by default): it
        // can go and another user's process take the name while this one waits. A query
        // that fails on this side says nothing of the holder, and is not counted. The
        // holder's time to answer ends with the wait.
        if (!told || polls.is_multiple_of(25))
            && let Ok(holder) = hostlock::query_holder_by(&addr, hostlock::answer_by(deadline))
        {
            unanswered = if holder.is_some() { 0 } else { unanswered + 1 };
            if hostlock::judge(holder.as_ref(), me, unanswered) != hostlock::Verdict::Wait {
                return None;
            }
            if let Some(holder) = holder
                && !told
            {
                told = true;
                on_wait(holder.who.as_deref().unwrap_or("another process"));
            }
        }
        polls = polls.wrapping_add(1);
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::sleep(left.min(poll));
    }
}

impl Drop for BuildLock {
    fn drop(&mut self) {
        let Some(mut inner) = self.inner.take() else {
            return;
        };
        {
            let (lock, cvar) = &*inner.stop;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        if let Some(hb) = inner.heartbeat.take() {
            let _ = hb.join();
        }
        let Some(client) = inner.locks.client() else {
            return;
        };
        let held = inner.held;
        let _ = block_on(async move { client.release(&held).await });
    }
}

// ---- build-failure memo (client of the vk-registry /lock/fail API) ----

/// How long a recorded build failure blocks a re-attempt of the same key in the same
/// pipeline. Generous — on the order of a slow pipeline's whole lifetime — since a new
/// pipeline id always bypasses it regardless.
const BUILD_FAIL_TTL: Duration = Duration::from_secs(6 * 3600);

/// Failure-memo pipeline for the lock API, by whose credential the memo goes with:
/// `Some(None)` uses the job token's pipeline. The node's own token has none, and the registry
/// refuses it memos, so it gets `None`, as does a request without a CI pipeline; any other
/// names the CI pipeline.
fn memo_pipeline(whose: Whose) -> Option<Option<String>> {
    match whose {
        Whose::Job => Some(None),
        Whose::Node => None,
        Whose::Own | Whose::Nobody => vk_host::jobid::pipeline_identity().map(Some),
    }
}

/// The lock and failure-memo name of `repo:tag` in `rg`: `<rg's prefix>/<repo>:<tag>`, so a
/// job token granted on that prefix covers it. Linux and Windows layers name theirs alike.
pub fn lock_name(rg: &Registry, repo: &str, tag: &str) -> String {
    match rg.base_url().map_or("", |(_, prefix)| prefix) {
        "" => format!("{repo}:{tag}"),
        prefix => format!("{prefix}/{repo}:{tag}"),
    }
}

/// A lock client for `rg`'s failure-memo endpoints, or `None` when there is nothing to talk
/// to: a local filesystem store (no server to keep memos), outside CI without a job token (no
/// pipeline id — a local `vk build`/`vk run` always retries, never memoized), with the node's
/// own token, or with no credential to be had. Shared setup for
/// [`check_build_failure`]/[`report_build_failure`].
fn fail_client(rg: &Registry) -> Option<(vk_registry::LockClient, Option<String>)> {
    let base = lock_base(rg)?;
    let (cred, whose) = credential(rg).ok()?;
    let pipeline = memo_pipeline(whose)?;
    let http = http_client(rg).ok()?;
    Some((
        vk_registry::LockClient::new(base, cred.client_auth(), http),
        pipeline,
    ))
}

/// Did `key` (a stage's final content hash) already fail to build earlier in this same
/// pipeline? `None` (the common case) means proceed with the build as usual — including
/// when there's nothing to ask (local store, or outside CI without a job token).
pub fn check_build_failure(rg: &Registry, key: &str) -> Option<vk_registry::FailInfo> {
    let (client, pipeline) = fail_client(rg)?;
    block_on(async move { client.recent_failure(key, pipeline.as_deref()).await })
}

/// Record that `key` just failed to build, so a peer in this same pipeline — another job
/// needing the same content-key, or this job's own runner-level retry — fails fast instead
/// of repeating the same doomed build. Best-effort no-op when there's nothing to tell (local
/// store, or outside CI without a job token).
pub fn report_build_failure(rg: &Registry, key: &str, reason: &str) {
    let Some((client, pipeline)) = fail_client(rg) else {
        return;
    };
    block_on(async move {
        client
            .record_failure(key, pipeline.as_deref(), reason, BUILD_FAIL_TTL)
            .await
    });
}

/// The credential a request to a `[registry]` carries. One resolver ([`credential`]) for every
/// client path (oci_client, raw HTTP, the lock API, the OCI client of [`crate::oci`]) so they
/// all present the same one.
pub enum Cred {
    None,
    Basic { user: String, pass: String },
    Bearer { token: String },
}

/// Whose credential [`credential`] chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// None: the request goes anonymously.
    Nobody,
    /// The section's own `token_file` or Basic pair.
    Own,
    /// A job's token.
    Job,
    /// The node's own token, which its hub issued.
    Node,
}

/// [`credential`]'s choice alone.
pub fn cred(rg: &Registry) -> Result<Cred> {
    credential(rg).map(|(cred, _)| cred)
}

/// The credential a request to `rg` carries, and whose it is:
///
/// 1. a job's token, while live. Past its expiry, a token the request needs (the job's own
///    content, [`crate::config::JobToken::required`]) is an error; any other request goes on
///    below, as an ordinary pull of a placed job's image does once its token expired;
/// 2. the section's own credential (`token_file`, else `username` and `password_file`);
/// 3. the node's own token, from its hub ([`Registry::node_token`]): an error once expired,
///    never a reason to go anonymous.
///
/// Only expiry moves on to the next: a request the job's token is refused is never tried
/// again with another. Called for each request, or each short-lived client, so a renewed
/// node token is what the next one sends.
pub fn credential(rg: &Registry) -> Result<(Cred, Whose)> {
    if let Some(job) = &rg.job_token {
        if let Some(token) = job.live() {
            let token = token.to_string();
            return Ok((Cred::Bearer { token }, Whose::Job));
        }
        if job.is_required() {
            bail!("the job's registry token has expired");
        }
    }
    match own_cred(rg)? {
        Cred::None => {}
        own => return Ok((own, Whose::Own)),
    }
    Ok(match rg.node_token()? {
        Some(node) => (Cred::Bearer { token: node.token }, Whose::Node),
        None => (Cred::None, Whose::Nobody),
    })
}

/// The section's own credential, and nothing else: a static bearer token (`token_file`)
/// takes precedence over Basic (`username` + `password_file`), else none. What a guest's
/// proxy lends under `proxy_guests`, which must never be a job's or the node's token.
pub fn own_cred(rg: &Registry) -> Result<Cred> {
    if let Some(tf) = &rg.token_file {
        // A bearer token carries no meaningful surrounding whitespace, so trim both ends
        // (unlike a password below, which may legitimately begin with whitespace and is
        // only `trim_end`ed). An empty token_file is a misconfiguration, not a request to
        // stay anonymous: reject it rather than send an empty `Bearer ` that only 401s.
        let token = std::fs::read_to_string(tf)
            .with_context(|| format!("reading {}", tf.display()))?
            .trim()
            .to_string();
        if token.is_empty() {
            bail!("registry.token_file {} is empty", tf.display());
        }
        return Ok(Cred::Bearer { token });
    }
    if !rg.username.is_empty() {
        let file = rg
            .password_file
            .as_ref()
            .context("registry.username set but no registry.password_file")?;
        let pass = std::fs::read_to_string(file)
            .with_context(|| format!("reading {}", file.display()))?
            .trim_end()
            .to_string();
        return Ok(Cred::Basic {
            user: rg.username.clone(),
            pass,
        });
    }
    Ok(Cred::None)
}

impl Cred {
    /// The oci_client auth for the manifest/blob paths.
    fn registry_auth(&self) -> RegistryAuth {
        match self {
            Cred::None => RegistryAuth::Anonymous,
            Cred::Basic { user, pass } => RegistryAuth::Basic(user.clone(), pass.clone()),
            Cred::Bearer { token } => RegistryAuth::Bearer(token.clone()),
        }
    }
    /// Attach the credential to a raw reqwest request.
    pub fn apply(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            Cred::None => req,
            Cred::Basic { user, pass } => req.basic_auth(user, Some(pass)),
            Cred::Bearer { token } => req.bearer_auth(token),
        }
    }
    /// The lock-client auth for the build-once `/lock/` API.
    fn client_auth(&self) -> vk_registry::ClientAuth {
        match self {
            Cred::None => vk_registry::ClientAuth::None,
            Cred::Basic { user, pass } => vk_registry::ClientAuth::Basic {
                user: user.clone(),
                pass: pass.clone(),
            },
            Cred::Bearer { token } => vk_registry::ClientAuth::Bearer {
                token: token.clone(),
            },
        }
    }
}

/// Upload an already-zstd-compressed blob under `digest` (the digest of its
/// *decompressed* form) with `Content-Encoding: zstd`, so the wire stays compressed
/// and the registry stores the frame verbatim. Monolithic OCI upload: POST a session,
/// then PUT the frame. Used only in `transparent_zstd` mode (a registry that
/// understands the encoding — virtkit's `regserve`).
async fn push_blob_zstd(
    http: &reqwest::Client,
    rg: &Registry,
    image: &OciReference,
    digest: &str,
    frame: bytes::Bytes,
) -> Result<()> {
    let scheme = if rg.insecure { "http" } else { "https" };
    let registry = image.resolve_registry();
    let repo = image.repository();
    let auth = cred(rg)?;
    let with_auth = |req: reqwest::RequestBuilder| auth.apply(req);

    // 1. begin an upload session.
    let uploads = format!("{scheme}://{registry}/v2/{repo}/blobs/uploads/");
    let resp = with_auth(
        http.post(&uploads)
            .header(reqwest::header::CONTENT_LENGTH, "0"),
    )
    .send()
    .await
    .and_then(turned_away)
    .context("POST blob upload")?;
    if resp.status() != reqwest::StatusCode::ACCEPTED {
        bail!("begin blob upload: HTTP {}", resp.status());
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .context("upload session returned no Location")?;
    // Location may be relative to the registry root.
    let location = if location.starts_with('/') {
        format!("{scheme}://{registry}{location}")
    } else {
        location.to_string()
    };

    // 2. PUT the compressed frame, tagged with its encoding and the canonical digest.
    let resp = with_auth(
        http.put(location)
            .query(&[("digest", digest)])
            .header(reqwest::header::CONTENT_ENCODING, "zstd")
            .body(frame),
    )
    .send()
    .await
    .and_then(turned_away)
    .context("PUT blob")?;
    if resp.status() != reqwest::StatusCode::CREATED {
        bail!("blob PUT: HTTP {}", resp.status());
    }
    Ok(())
}

/// Bare lowercase-hex sha256 (no `sha256:` prefix) — the raw-chunk cache key.
fn sha256_hex_raw(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
    }
    s
}

/// One ext4-chunk layer descriptor: its blob digest/size plus the offset+length
/// annotations the pull path reassembles from. `media_type` distinguishes a
/// compressed-digest chunk from a raw (`transparent_zstd`) one.
fn chunk_descriptor(
    media_type: &str,
    digest: &str,
    size: i64,
    offset: u64,
    length: u64,
) -> OciDescriptor {
    let mut annotations = BTreeMap::new();
    annotations.insert(ANN_OFFSET.to_string(), offset.to_string());
    annotations.insert(ANN_LENGTH.to_string(), length.to_string());
    OciDescriptor {
        media_type: media_type.to_string(),
        digest: digest.to_string(),
        size,
        annotations: Some(annotations),
        ..Default::default()
    }
}

/// Host-global raw-chunk cache dir (`$XDG_CACHE_HOME/virtkit/chunkmap`, else
/// `~/.cache/...`). None if neither is set (caching then disabled). Shared across all
/// worktrees/pushes: a chunk compressed once is never recompressed on the host again.
fn chunkmap_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("virtkit/chunkmap"))
}

/// Path of a raw-chunk cache entry, sharded by the first two hex chars so the dir
/// never holds a flat pile of entries.
fn chunkmap_path(dir: &Path, raw_hex: &str) -> PathBuf {
    let (shard, rest) = raw_hex.split_at(2.min(raw_hex.len()));
    dir.join(shard).join(rest)
}

/// Look up a raw chunk's cached blob (digest, size); None on any miss/parse failure, a
/// digest that is not canonical ([`image::digest_hex`]) included: it names a pushed layer.
fn chunkmap_get(dir: &Path, raw_hex: &str) -> Option<(String, i64)> {
    let text = std::fs::read_to_string(chunkmap_path(dir, raw_hex)).ok()?;
    let (digest, size) = text.trim().split_once(' ')?;
    image::digest_hex(digest).ok()?;
    Some((digest.to_string(), size.parse().ok()?))
}

/// Record a raw chunk -> (blob digest, size). Best-effort + atomic (tmp + rename),
/// safe for the concurrent push tasks and for several pushes sharing the cache.
fn chunkmap_put(dir: &Path, raw_hex: &str, digest: &str, size: i64) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let path = chunkmap_path(dir, raw_hex);
    let Some(parent) = path.parent() else { return };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = parent.join(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if std::fs::write(&tmp, format!("{digest} {size}")).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// The builtin cache backend: the regserve content-addressed store accessed
/// in-process — no server, no port, no auth. Selected by `Registry::local_root`
/// (a path/`file://` repo).
/// Writes the exact on-disk state the HTTP server writes (transparent-zstd-form
/// manifests, adaptively compressed blobs), so a `vk registry serve` on the same
/// root serves what local builds pushed and vice versa. Every operation holds the
/// store lock shared for its whole check→reference window; `vk registry gc` takes
/// it exclusive (see `vk_registry::Store::lock_shared`).
mod local {
    use super::*;
    use vk_registry::Store;

    pub(super) fn exists(root: &Path, name: &str, tag: &str) -> bool {
        let inner = || -> Result<bool> {
            let store = Store::new(root.to_path_buf())?;
            let _lock = store.lock_shared()?;
            Ok(store.get_manifest(name, tag)?.is_some())
        };
        inner().unwrap_or(false)
    }

    /// [`exists`] for every tag under one store open and one shared lock.
    pub(super) fn exists_many(root: &Path, name: &str, tags: &[&str]) -> Vec<bool> {
        Store::new(root.to_path_buf())
            .and_then(|store| store.has_manifests(name, tags))
            .unwrap_or_else(|_| vec![false; tags.len()])
    }

    pub(super) fn fetch_bundle(
        root: &Path,
        name: &str,
        tag: &str,
    ) -> Result<Option<FetchedBundle>> {
        let store = Store::new(root.to_path_buf())?;
        let _lock = store.lock_shared()?;
        let Some((digest, manifest, config)) = manifest_and_config(&store, name, tag)? else {
            return Ok(None);
        };
        let chunks = chunk_layers(manifest.layers).with_context(|| format!("{name}@{digest}"))?;
        Ok(Some(FetchedBundle {
            digest,
            chunks,
            total_size: config.total_size,
            meta: config.meta,
        }))
    }

    pub(super) fn try_pull_ext4(
        root: &Path,
        name: &str,
        tag: &str,
        dest: &Path,
    ) -> Result<Option<String>> {
        restore_ext4(&Store::new(root.to_path_buf())?, root, name, tag, dest)
    }

    /// [`try_pull_ext4`] from the store open as `store`, which was at `root`.
    pub(super) fn restore_ext4(
        store: &Store,
        root: &Path,
        name: &str,
        tag: &str,
        dest: &Path,
    ) -> Result<Option<String>> {
        let _lock = store.lock_shared()?;
        let Some((digest, manifest, config)) = manifest_and_config(store, name, tag)? else {
            return Ok(None);
        };
        let chunks = chunk_layers(manifest.layers).with_context(|| format!("{name}@{digest}"))?;
        check_placed(&chunks, config.total_size).with_context(|| format!("{name}@{digest}"))?;
        // tmp sibling + rename: a failed reassembly never leaves a partial file at
        // `dest` (which the caller would boot). On a fully-cached build nothing has
        // created the destination dir yet.
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let tmp = dest.with_extension("pull.tmp");
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        out.set_len(config.total_size)
            .with_context(|| format!("sizing {}", tmp.display()))?;
        let pool = Arc::new(ChunkPool::default());
        reassemble_parallel(&chunks, |layer| {
            // self-describing via media type: a raw-digest chunk's canonical bytes ARE
            // the data; a compressed-digest chunk's canonical bytes are a zstd frame.
            let frame_digest = layer.media_type == CHUNK_MEDIA_TYPE;
            let hex = image::digest_hex(&layer.digest)?;
            let missing = || {
                format!(
                    "cached chunk {} missing from {}",
                    layer.digest,
                    root.display()
                )
            };
            // The store can wrap either chunk type in a zstd frame.
            let (file, stored_zstd) = store.open_blob(hex)?.with_context(missing)?;
            let stored = chunks::read_opened(&pool, file, &layer.digest);
            let stored = stored.with_context(|| {
                format!(
                    "reading cached chunk {} from {}",
                    layer.digest,
                    root.display()
                )
            })?;
            let (blob, compressed) = match (stored_zstd, frame_digest) {
                // A raw-digest chunk stored as a frame: one decode gives its bytes.
                (true, false) => (stored.into_bytes(), true),
                // A frame the store compressed again: undo the store's encoding first.
                (true, true) => {
                    check_blob_size(layer, MAX_CHUNK_BLOB)?;
                    let mut frame = pool.lend(chunks::Class::Wire);
                    pool.decode(&stored, layer.size as u64, &mut frame)
                        .with_context(|| format!("decoding the stored blob {}", layer.digest))?;
                    drop(stored);
                    (frame.into_bytes(), true)
                }
                (false, _) => (stored.into_bytes(), frame_digest),
            };
            pool.place(
                layer,
                &blob,
                compressed,
                config.total_size,
                |offset, raw| {
                    write_chunk_sparse(&out, offset, raw)
                        .with_context(|| format!("writing a chunk into {}", tmp.display()))
                },
            )
        })?;
        drop(out);
        let _ = std::fs::remove_file(dest);
        std::fs::rename(&tmp, dest)
            .with_context(|| format!("placing pulled ext4 at {}", dest.display()))?;
        Ok(Some(digest))
    }

    /// Which of `Store`'s two blob directories actually holds `hex` — `put_blob` picks
    /// adaptively per blob (whichever form is smaller), independent of the manifest layer's
    /// `media_type` (this codebase's local pushes always tag `CHUNK_MEDIA_TYPE_RAW`, so the
    /// media type alone can't tell us which directory a chunk landed in). A blob that cannot be
    /// looked at is an error, not a missing one. The one found is dated for the store's gc, as
    /// it is about to be read.
    fn local_blob_codec(store: &Store, root: &Path, hex: &str) -> Result<u8> {
        let Some(zstd) = store.blob_codec(hex)? else {
            bail!("cached chunk sha256:{hex} missing from {}", root.display());
        };
        Ok(match zstd {
            true => VK_RO_IMG_CODEC_ZSTD,
            false => VK_RO_IMG_CODEC_RAW,
        })
    }

    /// Lazy counterpart of [`try_pull_ext4`]: write a `.vk_ro_img` manifest over the store's
    /// own blob directories instead of reassembling a raw ext4 — no decompression, no
    /// full-size sparse file. `root` doubles as the `.vk_ro_img`'s `cache_dir` (layout
    /// `store_root`), so no data is read or copied here at all, only the manifest is parsed.
    /// The view's chunks are added to `lease` under the same store lock they were found under.
    pub(super) fn try_pull_ext4_lazy(
        root: &Path,
        name: &str,
        tag: &str,
        dest: super::ViewTo<'_>,
        lease: Option<&super::BuildLease>,
    ) -> Result<Option<super::LazyView>> {
        let dir = Dir::create_all(root, 0o777)
            .map(Arc::new)
            .with_context(|| format!("creating {}", root.display()))?;
        let store = Store::new_in(Arc::clone(&dir))?;
        let lock = store.lock_shared()?;
        let Some((digest, manifest, config)) = manifest_and_config(&store, name, tag)? else {
            return Ok(None);
        };
        let layers =
            chunk_layers(manifest.layers.clone()).with_context(|| format!("{name}@{digest}"))?;
        check_placed(&layers, config.total_size).with_context(|| format!("{name}@{digest}"))?;
        // A chunk pushed as a zstd frame, and named by the frame's digest, is in the store as a
        // blob that is the frame: a view would take it for the chunk's own bytes.
        if layers.iter().any(|l| l.media_type == CHUNK_MEDIA_TYPE) {
            if let super::ViewTo::Held { dest, .. } = dest {
                bail!(
                    "{name}@{digest} was pushed with compressed chunks, which {dest} cannot read in place"
                );
            }
            return Ok(Some(super::LazyView {
                digest,
                protected: false,
                dir,
            }));
        }
        let mut chunks = Vec::with_capacity(layers.len());
        for layer in &layers {
            let (offset, length) = chunk_bounds(layer, config.total_size)?;
            let hex = image::digest_hex(&layer.digest)?;
            chunks.push(LazyChunk {
                offset,
                length: u32::try_from(length).context("chunk length")?,
                codec: local_blob_codec(&store, root, hex)?,
                digest: digest_bytes(&layer.digest)?,
            });
        }
        chunks.sort_unstable_by_key(|c| c.offset);
        let hexes = manifest
            .layers
            .iter()
            .map(|l| image::digest_hex(&l.digest))
            .collect::<Result<Vec<_>>>()?;
        let protected = lease.is_some_and(|l| l.add(&store, &lock, hexes));
        dest.write(config.total_size, root, &chunks)?;
        Ok(Some(super::LazyView {
            digest,
            protected,
            dir,
        }))
    }

    pub(super) fn push_ext4(
        root: &Path,
        name: &str,
        tag: &str,
        ext4: &Path,
        boot_kind: &str,
    ) -> Result<String> {
        let store = Store::new(root.to_path_buf())?;
        let _lock = store.lock_shared()?;
        let total_size = std::fs::metadata(ext4)
            .with_context(|| format!("stat {}", ext4.display()))?
            .len();
        let mut layers: Vec<OciDescriptor> = Vec::new();
        // hole-aware like the HTTP push: only the data extents are read and chunked.
        let regions = file_data_extents(ext4, total_size)?;
        chunk_regions_into(
            &store,
            &regions,
            ext4,
            |start, len| file_region(ext4, start, len),
            &mut layers,
        )?;
        let config = cache_config(&layers, total_size, boot_kind, None);
        put_bundle_manifest(&store, name, tag, layers, config)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_disk_diff(
        root: &Path,
        name: &str,
        tag: &str,
        disk: &Path,
        dirs: &ChunkDirs,
        boot_kind: &str,
        total_size: u64,
        dirty: &[(u64, u64)],
        holes: &[(u64, u64)],
        parent_layers: &[OciDescriptor],
        meta: Option<serde_json::Value>,
        readable: Option<&[(u64, u64)]>,
    ) -> Result<(Vec<OciDescriptor>, u64, String)> {
        let store = Store::new(root.to_path_buf())?;
        let _lock = store.lock_shared()?;
        // same shape as push_disk_diff_async: reuse clean parent chunks, drop freed ones as
        // holes, re-chunk the dirty ones from the captured overlay, then chunk writes into
        // former holes.
        let mut q = crate::qcow2::Qcow2::open_held(disk, dirs)?;
        let mut layers: Vec<OciDescriptor> = Vec::with_capacity(parent_layers.len());
        let mut covered: Vec<(u64, u64)> = Vec::with_capacity(parent_layers.len());
        let touched = touched_ranges(dirty, holes);
        // The store put at this path since the parent was pushed may lack its chunks, and a
        // manifest naming them could not be restored. The whole disk is chunked again then,
        // which a snapshot of part of it refuses. Those found are dated as used.
        let mut parent_layers = parent_layers;
        for layer in parent_layers {
            let (offset, length) = chunk_placement(layer)?;
            if !chunk_regenerates(offset, length, &touched)
                && store
                    .blob_codec(image::digest_hex(&layer.digest)?)?
                    .is_none()
            {
                parent_layers = &[];
                break;
            }
        }
        for layer in parent_layers {
            let (offset, length) = chunk_placement(layer)?;
            covered.push((offset, length));
            if !chunk_regenerates(offset, length, &touched) {
                layers.push(layer.clone());
                continue;
            }
            ensure_readable(readable, offset, length, disk)?;
            // Written and/or partly freed: regenerate from the overlay, then force the
            // fully-freed sub-ranges to zero so a straddling chunk keeps its live bytes while a
            // hole never reassembles as the parent's stale data.
            let mut buf = vec![0u8; length as usize];
            q.read_at(offset, &mut buf).with_context(|| {
                format!("reading {length} bytes at {offset} from {}", disk.display())
            })?;
            zero_ranges(&mut buf, offset, holes);
            if buf.iter().all(|&b| b == 0) {
                continue; // fully freed/zeroed since the parent — the pull leaves a hole
            }
            let digest = store.put_blob(&buf)?;
            layers.push(chunk_descriptor(
                CHUNK_MEDIA_TYPE_RAW,
                &digest,
                buf.len() as i64,
                offset,
                length,
            ));
        }
        let new_regions = if parent_layers.is_empty() {
            ensure_readable(readable, 0, q.virtual_size(), disk)?;
            // Freed ranges stay holes here too: the chain still has their old bytes.
            let mut holes = holes.to_vec();
            holes.sort_unstable();
            subtract_extents(&q.chain_data_extents()?, &holes)
        } else {
            covered.sort_unstable();
            let mut dirty_sorted = dirty.to_vec();
            dirty_sorted.sort_unstable();
            subtract_extents(&dirty_sorted, &covered)
        };
        for &(start, len) in &new_regions {
            ensure_readable(readable, start, len, disk)?;
        }
        chunk_regions_into(
            &store,
            &new_regions,
            disk,
            |start, len| {
                // a private qcow2 handle per region: the mapping cache is not shared, and a
                // reader owns its position.
                Ok(crate::qcow2::RegionReader::new(
                    crate::qcow2::Qcow2::open_held(disk, dirs)?,
                    start,
                    len,
                ))
            },
            &mut layers,
        )?;
        let ret = layers.clone();
        let config = cache_config(&layers, total_size, boot_kind, meta);
        let digest = put_bundle_manifest(&store, name, tag, layers, config)?;
        Ok((ret, total_size, digest))
    }

    /// A reader over `[start, start+len)` of a plain file — its own descriptor, so regions
    /// can be read concurrently without sharing a file position.
    fn file_region(path: &Path, start: u64, len: u64) -> Result<std::io::Take<std::fs::File>> {
        let mut f =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        f.seek(SeekFrom::Start(start))?;
        Ok(f.take(len))
    }

    /// The read-ahead window a region is chunked in. Must exceed [`CDC_MAX`] by enough
    /// that a window holds several chunks: only a window's trailing partial chunk is ever
    /// carried forward, so the carry memmove is paid per window rather than per chunk.
    const CHUNK_WINDOW: usize = 64 << 20;

    /// A region's index paired with its chunk descriptors, one entry per region.
    type RegionChunks = Vec<(usize, Vec<OciDescriptor>)>;

    /// FastCDC-chunk every region of `label` into the store, appending a raw-digest
    /// descriptor per non-zero chunk — the local counterpart of `chunk_region` (the store
    /// handles compression and dedup). `open` yields a reader positioned at a region.
    ///
    /// Regions are processed concurrently. Each is chunked independently, exactly as when
    /// they were walked in sequence, so the cut points — and every resulting digest — are
    /// identical whatever order or parallelism the workers end up with; only the wall time
    /// changes. Descriptors are re-sorted into region order so the manifest is stable too.
    fn chunk_regions_into<F, R>(
        store: &Store,
        regions: &[(u64, u64)],
        label: &Path,
        open: F,
        layers: &mut Vec<OciDescriptor>,
    ) -> Result<()>
    where
        F: Fn(u64, u64) -> Result<R> + Sync,
        R: Read,
    {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        if regions.is_empty() {
            return Ok(());
        }
        // Each worker owns up to a CHUNK_WINDOW buffer.
        let workers = chunk_workers(regions.len());
        let cursor = AtomicUsize::new(0);
        let cursor = &cursor;
        let open = &open;
        let groups: Vec<Result<RegionChunks>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(move || {
                        // One window per worker, reused across the regions it claims: a
                        // median region is a fraction of the window, so allocating per
                        // region would dominate the work of chunking it.
                        let mut buf: Vec<u8> = Vec::new();
                        let mut acc = Vec::new();
                        loop {
                            let i = cursor.fetch_add(1, Relaxed);
                            let Some(&(start, len)) = regions.get(i) else {
                                break;
                            };
                            let mut region = Vec::new();
                            chunk_region_into(
                                store,
                                open(start, len)?,
                                start,
                                len,
                                label,
                                &mut buf,
                                CHUNK_WINDOW,
                                &mut region,
                            )?;
                            acc.push((i, region));
                        }
                        Ok(acc)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("a chunk worker panicked"))
                .collect()
        });
        let mut done: RegionChunks = Vec::new();
        for group in groups {
            done.extend(group?);
        }
        done.sort_unstable_by_key(|(i, _)| *i);
        layers.extend(done.into_iter().flat_map(|(_, d)| d));
        Ok(())
    }

    /// Chunk one region into `layers`, reading through `buf` (grown as needed and reused
    /// across regions by the caller).
    #[allow(clippy::too_many_arguments)]
    fn chunk_region_into(
        store: &Store,
        mut reader: impl Read,
        start: u64,
        len: u64,
        label: &Path,
        buf: &mut Vec<u8>,
        window: usize,
        layers: &mut Vec<OciDescriptor>,
    ) -> Result<()> {
        // Right-sized to the region: most regions are far smaller than the window, and
        // zeroing a full window for each would cost more than chunking it.
        let want = (len as usize).clamp(1, window);
        if buf.len() < want {
            buf.resize(want, 0);
        }
        let win = &mut buf[..want];
        let mut filled = 0usize; // live bytes in win
        let mut base = 0u64; // region offset of win[0]
        let mut read = 0u64; // bytes taken from the reader so far
        let mut eof = false;
        loop {
            while !eof && filled < win.len() {
                let n = reader
                    .read(&mut win[filled..])
                    .with_context(|| format!("reading {}", label.display()))?;
                if n == 0 {
                    eof = true;
                } else {
                    filled += n;
                    read += n as u64;
                }
            }
            // The region is exhausted once `len` bytes have been taken, whether or not the
            // reader was asked for one more and answered 0 — a window sized exactly to the
            // region fills without ever seeing that short read, and treating it as "more to
            // come" would defer (and, for a single-chunk region, discard) its last chunk.
            if read >= len {
                eof = true;
            }
            if filled == 0 {
                break;
            }
            // Cut points over the window, zero-copy — no per-chunk allocation and no
            // per-chunk carry of the unconsumed remainder. Unless the source is exhausted
            // the window's last chunk may only look complete because the window ran out,
            // so it is carried into the next window instead of being emitted short.
            let cuts: Vec<(usize, usize)> =
                fastcdc::v2020::FastCDC::new(&win[..filled], CDC_MIN, CDC_AVG, CDC_MAX)
                    .map(|c| (c.offset, c.length))
                    .collect();
            let keep = if eof {
                cuts.len()
            } else {
                cuts.len().saturating_sub(1)
            };
            let cuts = &cuts[..keep];
            for &(off, cl) in cuts {
                let data = &win[off..off + cl];
                if data.iter().all(|&b| b == 0) {
                    continue; // hole — the pull fills the gap with zeros
                }
                let digest = store.put_blob(data)?;
                layers.push(chunk_descriptor(
                    CHUNK_MEDIA_TYPE_RAW,
                    &digest,
                    cl as i64,
                    start + base + off as u64,
                    cl as u64,
                ));
            }
            let consumed = cuts.last().map_or(0, |&(o, l)| o + l);
            if consumed == 0 {
                // Reachable only when a full window forces a single cut, i.e. the window
                // does not exceed CDC_MAX — refuse rather than silently truncate the region.
                bail!("chunk window {window} B does not exceed CDC_MAX");
            }
            win.copy_within(consumed..filled, 0);
            base += consumed as u64;
            filled -= consumed;
            if eof && filled == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Push a bundle directory (`runner.ext4` + `boot.kind`, optionally `vmlinuz` /
    /// `initrd.img` / the `runner.ext4.json` config sidecar) into the local store — the
    /// in-process counterpart of `push_async`, writing the identical on-disk state.
    pub(super) fn push_bundle(root: &Path, dir: &Path, name: &str, tag: &str) -> Result<String> {
        let store = Store::new(root.to_path_buf())?;
        let _lock = store.lock_shared()?;
        let ext4 = dir.join("runner.ext4");
        let total_size = std::fs::metadata(&ext4)
            .with_context(|| format!("stat {}", ext4.display()))?
            .len();
        let has_kernel = dir.join("vmlinuz").is_file();
        let has_initrd = dir.join("initrd.img").is_file();
        let mut config = bundle_config_from_dir(dir, total_size, 0, has_kernel, has_initrd)?;
        let mut layers: Vec<OciDescriptor> = Vec::new();
        let regions = file_data_extents(&ext4, total_size)?;
        chunk_regions_into(
            &store,
            &regions,
            &ext4,
            |start, len| file_region(&ext4, start, len),
            &mut layers,
        )?;
        // the ext4's chunks alone; the kernel/initrd blobs below are not chunk layers.
        let chunk_count = layers.len();
        if has_kernel {
            layers.push(put_file(&store, &dir.join("vmlinuz"), KERNEL_MEDIA_TYPE)?);
        }
        if has_initrd {
            layers.push(put_file(
                &store,
                &dir.join("initrd.img"),
                INITRD_MEDIA_TYPE,
            )?);
        }
        config.chunk_count = chunk_count;
        put_bundle_manifest(&store, name, tag, layers, config)
    }

    /// Store a whole file (kernel/initrd) as one raw blob, returning its layer descriptor —
    /// the local counterpart of `push_file`.
    fn put_file(store: &Store, path: &Path, media_type: &str) -> Result<OciDescriptor> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let size = data.len() as i64;
        let digest = store.put_blob(&data)?;
        Ok(OciDescriptor {
            media_type: media_type.to_string(),
            digest,
            size,
            ..Default::default()
        })
    }

    /// Store the config blob + the bundle manifest and tag it — the local counterpart
    /// of the config/manifest tail of `push_async`/`push_disk_diff_async`, producing
    /// the identical manifest JSON. Returns the manifest digest.
    fn put_bundle_manifest(
        store: &Store,
        name: &str,
        tag: &str,
        layers: Vec<OciDescriptor>,
        config: BundleConfig,
    ) -> Result<String> {
        let config_json = serde_json::to_vec(&config).context("serializing the bundle config")?;
        let config_digest = store.put_blob(&config_json)?;
        let config_desc = OciDescriptor {
            media_type: CONFIG_MEDIA_TYPE.to_string(),
            digest: config_digest,
            size: config_json.len() as i64,
            ..Default::default()
        };
        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
            artifact_type: Some(ARTIFACT_TYPE.to_string()),
            config: config_desc,
            layers,
            subject: None,
            annotations: None,
        };
        let body = serde_json::to_vec(&manifest).context("serializing the bundle manifest")?;
        store.put_manifest(name, tag, OCI_IMAGE_MEDIA_TYPE, &body)
    }

    /// The bundle config a build-cache snapshot carries: chunk layers only, and none of
    /// the bundle extras (`push_bundle` fills those in from the bundle dir).
    fn cache_config(
        layers: &[OciDescriptor],
        total_size: u64,
        boot_kind: &str,
        meta: Option<serde_json::Value>,
    ) -> BundleConfig {
        BundleConfig {
            total_size,
            chunk_count: layers.len(),
            boot_kind: boot_kind.to_string(),
            compression: "zstd".to_string(),
            has_kernel: false,
            has_initrd: false,
            run_config: None,
            meta,
        }
    }

    /// Resolve `<name>:<tag>` to its parsed manifest + bundle config, `None` when the
    /// tag is absent. A hit bumps the tag's mtime (the gc retention record).
    fn manifest_and_config(
        store: &Store,
        name: &str,
        tag: &str,
    ) -> Result<Option<(String, OciImageManifest, BundleConfig)>> {
        let Some((digest, bytes, _ctype)) = store.get_manifest(name, tag)? else {
            return Ok(None);
        };
        let manifest: OciImageManifest =
            serde_json::from_slice(&bytes).context("parsing the bundle manifest")?;
        check_descriptors(&manifest).with_context(|| format!("{name}@{digest}"))?;
        let config = store
            .get_blob(image::digest_hex(&manifest.config.digest)?)?
            .with_context(|| format!("bundle config blob {} missing", manifest.config.digest))?;
        let config: BundleConfig =
            serde_json::from_slice(&config).context("parsing the bundle config blob")?;
        Ok(Some((digest, manifest, config)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// `exists_many` answers one bool per tag, in the order asked, present tags true and
        /// absent ones false — the mapping the resume probe relies on.
        #[test]
        fn exists_many_answers_each_tag_in_order() {
            let dir = crate::testtmp::root().join(format!("vk-exists-many-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let root = dir.join("store");
            let store = Store::new(root.clone()).unwrap();
            store
                .put_manifest("cache", "a", OCI_IMAGE_MEDIA_TYPE, b"{}")
                .unwrap();
            store
                .put_manifest("cache", "c", OCI_IMAGE_MEDIA_TYPE, b"{}")
                .unwrap();
            // present, absent, present, absent — kept in the order asked.
            assert_eq!(
                exists_many(&root, "cache", &["a", "b", "c", "d"]),
                vec![true, false, true, false],
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// Deterministic non-zero filler (a chunk of zeros is legitimately dropped as a
        /// hole, which would mask data loss).
        fn filler(len: usize, seed: u32) -> Vec<u8> {
            let mut s = seed | 1;
            (0..len)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 17;
                    s ^= s << 5;
                    (s >> 8) as u8 | 1
                })
                .collect()
        }

        /// Chunk a region and reassemble it from the stored blobs, exactly as a pull would.
        /// Guards the whole chunker: a dropped, duplicated or misplaced chunk cannot survive
        /// a byte-for-byte comparison the way it survives a plausible-looking digest.
        fn roundtrip(len: usize, window: usize) {
            let dir = crate::testtmp::root()
                .join(format!("vk-chunk-{}-{len}-{window}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::new(dir.join("store")).unwrap();
            let data = filler(len, len as u32 + window as u32);
            let mut layers = Vec::new();
            let mut buf = Vec::new();
            chunk_region_into(
                &store,
                &data[..],
                0,
                len as u64,
                Path::new("test"),
                &mut buf,
                window,
                &mut layers,
            )
            .unwrap();
            let mut out = vec![0u8; len];
            for l in &layers {
                let (off, n) = chunk_placement(l).unwrap();
                let hex = l.digest.strip_prefix("sha256:").unwrap();
                let blob = store.get_blob(hex).unwrap().expect("chunk blob stored");
                out[off as usize..(off + n) as usize].copy_from_slice(&blob);
            }
            assert_eq!(
                out, data,
                "reassembly differs for len={len} window={window}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn chunking_roundtrips_regions_around_the_cdc_bounds() {
            let mib = 1 << 20;
            // A region below CDC_MAX is a single chunk, and a window sized exactly to it
            // fills without ever seeing a short read — the case that silently dropped the
            // whole region when EOF was inferred from the reader alone.
            roundtrip(14 * mib, CHUNK_WINDOW);
            roundtrip(CDC_MIN, CHUNK_WINDOW);
            roundtrip(CDC_MAX, CHUNK_WINDOW);
            // Larger than its window, so the trailing partial chunk is carried forward.
            roundtrip(40 * mib, 17 * mib);
            roundtrip(35 * mib, 17 * mib);
        }

        /// The windowed slice chunker must cut exactly where `StreamCDC` — the HTTP push
        /// path, and the producer of every pre-existing cache entry — cuts: dedup across
        /// pushes rides on the digests, and therefore the cut points, staying identical.
        #[test]
        fn windowed_cuts_match_streamcdc() {
            let mib = 1 << 20;
            // spans several windows, so carried trailing chunks are exercised too.
            let data = filler(40 * mib, 0xc75);
            let dir = crate::testtmp::root().join(format!("vk-cuts-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::new(dir.join("store")).unwrap();
            let mut layers = Vec::new();
            let mut buf = Vec::new();
            chunk_region_into(
                &store,
                &data[..],
                0,
                data.len() as u64,
                Path::new("test"),
                &mut buf,
                17 * mib,
                &mut layers,
            )
            .unwrap();
            let got: Vec<(u64, u64)> = layers.iter().map(|l| chunk_placement(l).unwrap()).collect();
            let want: Vec<(u64, u64)> = fastcdc::v2020::StreamCDC::new(
                std::io::Cursor::new(&data),
                CDC_MIN,
                CDC_AVG,
                CDC_MAX,
            )
            .map(|c| {
                let c = c.unwrap();
                (c.offset, c.length as u64)
            })
            .collect();
            assert_eq!(got, want, "windowed cut points diverge from StreamCDC");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A store replaced at its path between two restores of a build: the second view, over
        /// another directory than the build's lease is in, is not leased, so the build
        /// restores it in full, and the lease stays where it was taken.
        #[test]
        fn a_restore_from_a_replaced_store_is_not_leased() {
            let dir =
                crate::testtmp::root().join(format!("vk-lazy-replaced-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (root, aside) = (dir.join("store"), dir.join("aside"));
            let ext4 = dir.join("runner.ext4");
            std::fs::write(&ext4, filler(1 << 20, 0x1234)).unwrap();
            local::push_ext4(&root, "img", "t1", &ext4, "generic").unwrap();
            let lazy = dir.join("runner.vk_ro_img");
            let lease = super::super::BuildLease::default();
            let restore = || {
                local::try_pull_ext4_lazy(&root, "img", "t1", ViewTo::Path(&lazy), Some(&lease))
                    .unwrap()
                    .expect("tag present")
                    .protected
            };
            assert!(restore());
            std::fs::rename(&root, &aside).unwrap();
            local::push_ext4(&root, "img", "t1", &ext4, "generic").unwrap();
            assert!(!restore(), "leased under another directory's lock");
            assert!(!root.join("leases").exists());
            assert_eq!(std::fs::read_dir(aside.join("leases")).unwrap().count(), 1);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// `try_pull_ext4_lazy`'s manifest must describe exactly the bytes a real (eager)
        /// pull would reassemble: same total size, chunks offset-sorted and contiguous, and
        /// each one's referenced blob — read the same way `LazyChunkStorage` on the libkrun
        /// side would (probe `blobs/zstd` before falling back to `blobs/sha256`, matching
        /// `local_blob_codec`) — decompresses back to the matching slice of the source data.
        #[test]
        fn lazy_manifest_describes_exactly_what_an_eager_pull_would_reassemble() {
            for unsharded in [false, true] {
                lazy_manifest_matches_an_eager_pull(unsharded);
            }
        }

        /// [`lazy_manifest_describes_exactly_what_an_eager_pull_would_reassemble`] over a
        /// sharded store, or over one a `vk` from before shards made when `unsharded`.
        fn lazy_manifest_matches_an_eager_pull(unsharded: bool) {
            let dir = crate::testtmp::root().join(format!(
                "vk-lazy-manifest-{unsharded}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let root = dir.join("store");
            if unsharded {
                // What a store from before shards has: its directories, and no layout file.
                for sub in ["blobs/sha256", "blobs/zstd", "uploads/owners", "repos"] {
                    std::fs::create_dir_all(root.join(sub)).unwrap();
                }
            }
            let mib = 1 << 20;
            let data = filler(10 * mib, 0xa5a5);
            let ext4 = dir.join("runner.ext4");
            std::fs::write(&ext4, &data).unwrap();

            local::push_ext4(&root, "img", "t1", &ext4, "generic").unwrap();
            let lazy = dir.join("runner.vk_ro_img");
            // Without a lease to add to, as a Windows layer pull asks: none is taken.
            let unleased = local::try_pull_ext4_lazy(&root, "img", "t1", ViewTo::Path(&lazy), None)
                .unwrap()
                .expect("tag present");
            assert!(!unleased.protected);
            assert!(!root.join("leases").exists(), "no lease without a build's");
            let lease = super::super::BuildLease::default();
            let view =
                local::try_pull_ext4_lazy(&root, "img", "t1", ViewTo::Path(&lazy), Some(&lease))
                    .unwrap()
                    .expect("tag present");
            assert!(view.digest.starts_with("sha256:"));
            assert!(view.protected, "a view over a local store is leased");
            assert!(view.dir.same(&Dir::open(&root).unwrap()).unwrap());
            // A second restore adds to the build's one lease.
            local::try_pull_ext4_lazy(&root, "img", "t1", ViewTo::Path(&lazy), Some(&lease))
                .unwrap();
            let leases: Vec<_> = std::fs::read_dir(root.join("leases"))
                .unwrap()
                .flatten()
                .collect();
            assert_eq!(leases.len(), 1);
            let leased = std::fs::read_to_string(leases[0].path()).unwrap();

            let bytes = std::fs::read(&lazy).unwrap();
            let mut p = 0usize;
            let take = |p: &mut usize, n: usize| -> Vec<u8> {
                let out = bytes[*p..*p + n].to_vec();
                *p += n;
                out
            };
            assert_eq!(&take(&mut p, 8), VK_RO_IMG_MAGIC);
            let total_size = u64::from_le_bytes(take(&mut p, 8).try_into().unwrap());
            assert_eq!(total_size, data.len() as u64);
            let layout = take(&mut p, 1)[0];
            assert_eq!(layout, VK_RO_IMG_LAYOUT_STORE_ROOT);
            let cache_dir_len = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap()) as usize;
            let cache_dir = String::from_utf8(take(&mut p, cache_dir_len)).unwrap();
            assert_eq!(Path::new(&cache_dir), root);
            let chunk_count = u64::from_le_bytes(take(&mut p, 8).try_into().unwrap()) as usize;
            assert!(
                chunk_count >= 2,
                "expected several chunks, got {chunk_count}"
            );
            assert_eq!(
                leased.lines().filter(|l| !l.is_empty()).count(),
                2 * chunk_count,
                "every chunk is leased, by each restore"
            );
            drop(lease);
            assert_eq!(std::fs::read_dir(root.join("leases")).unwrap().count(), 0);

            let mut expect_offset = 0u64;
            for _ in 0..chunk_count {
                let offset = u64::from_le_bytes(take(&mut p, 8).try_into().unwrap());
                let length = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap());
                let codec = take(&mut p, 1)[0];
                let digest_raw = take(&mut p, 32);
                let hex: String = digest_raw.iter().map(|b| format!("{b:02x}")).collect();

                assert_eq!(offset, expect_offset, "chunks must be contiguous");
                let sub = if codec == VK_RO_IMG_CODEC_ZSTD {
                    "blobs/zstd"
                } else {
                    "blobs/sha256"
                };
                let path = match unsharded {
                    true => root.join(sub).join(&hex),
                    false => vk_registry::shard_path(&root.join(sub), &hex),
                };
                let stored =
                    std::fs::read(&path).unwrap_or_else(|e| panic!("chunk {hex} in {sub}: {e}"));
                let raw = if codec == VK_RO_IMG_CODEC_ZSTD {
                    zstd::decode_all(&stored[..]).unwrap()
                } else {
                    stored
                };
                assert_eq!(raw.len(), length as usize);
                assert_eq!(
                    raw,
                    data[offset as usize..offset as usize + length as usize],
                    "chunk at offset {offset} doesn't match the source data"
                );
                expect_offset += length as u64;
            }
            assert_eq!(expect_offset, total_size);
            assert_eq!(p, bytes.len(), "trailing bytes after the last chunk record");

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Registries served for tests, here and in vk-driver.
#[cfg(any(test, feature = "test-util"))]
pub mod testutil {
    use std::path::Path;

    use crate::config::Registry;

    /// A `vk-registry` on a loopback port, served from its own thread and runtime so the
    /// blocking `push` can drive it — the same shape `vk-registry`'s own e2e tests use.
    pub fn spawn_registry(state: std::sync::Arc<vk_registry::ServerState>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                let _ = vk_registry::serve_on(l, state).await;
            });
        });
        format!("{addr}")
    }

    /// A [`Registry`] reaching, over plain HTTP, a `vk-registry` serving the store at `root`
    /// with no accounts.
    pub fn served_store(root: &Path) -> Registry {
        let store = std::sync::Arc::new(vk_registry::Store::new(root.to_path_buf()).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        Registry::for_share(url, true, None, String::new(), None, None, None)
    }

    /// A `vk-registry` serving `store` over plain HTTP, every request checked against `auth`.
    /// Returns its `host:port`.
    pub fn serve_store(
        store: std::sync::Arc<vk_registry::Store>,
        auth: vk_registry::auth::Auth,
    ) -> String {
        let _ = vk_tls::install_default();
        spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store,
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(auth),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }))
    }

    /// A registry that answers every manifest request with the HTTP `status` alone, and any
    /// other with 200. Returns its `host:port` and the request lines it got.
    pub fn serve_manifest_status(
        status: u16,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        serve_answers(move |request| match request.contains("/manifests/") {
            true => (status, String::new()),
            false => (200, String::new()),
        })
    }

    /// A registry that has no image, and answers a request to receive a share with the HTTP
    /// `status` and `body`. Returns its `host:port` and the request lines it got.
    pub fn serve_receipt(
        status: u16,
        body: &str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let body = body.to_string();
        let receive = format!("POST {} ", vk_registry::artifacts::shares::RECEIVE_PATH);
        serve_answers(move |request| match request {
            r if r.starts_with(&receive) => (status, body.clone()),
            r if r.contains("/manifests/") => {
                let unknown = r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":""}]}"#;
                (404, unknown.to_string())
            }
            _ => (200, String::new()),
        })
    }

    /// A registry that answers each request line with the HTTP status and the body that `answer`
    /// gives. Returns its `host:port` and the request lines it got.
    fn serve_answers(
        answer: impl Fn(&str) -> (u16, String) + Send + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, Write};
        let _ = vk_tls::install_default();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = std::io::BufReader::new(stream.try_clone().unwrap()).lines();
                let Some(Ok(request)) = lines.next() else {
                    continue;
                };
                while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                let (status, body) = answer(&request);
                log.lock().unwrap().push(request);
                // The client may be gone.
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (addr, asked)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn a_restore_summary_separates_repeated_chunks_from_cached_ones() {
        let mut counts = RestoreCounts::default();
        counts.add(true, 1);
        counts.add(false, 1);
        assert_eq!(counts.to_string(), "1 fetched, 1 cached");
        // A chunk downloaded once and placed three times was never in the cache.
        counts.add(true, 3);
        assert_eq!(counts.to_string(), "2 fetched, 1 cached, 2 repeated");
        assert_eq!(counts.total(), 5);
    }

    fn live_token() -> crate::config::JobToken {
        crate::config::JobToken::new("vkt_x.y", u64::MAX)
    }

    /// A layer's lock and memo name is its repository path under the cache's prefix, so a
    /// job's token on that prefix covers it.
    #[test]
    fn locks_and_memos_are_named_under_the_caches_prefix() {
        let at = |repo: &str| {
            Registry::for_share(repo.into(), false, None, String::new(), None, None, None)
        };
        let node = at("reg.example");
        let scoped = at_path(&node, "ci-build/gl/42/protected/all", Some(live_token())).unwrap();
        assert_eq!(
            lock_name(&scoped, "build-cache", "win-abc"),
            "ci-build/gl/42/protected/all/build-cache:win-abc"
        );
        assert_eq!(
            lock_name(&at("https://Reg.example/shared/"), "build-cache", "k"),
            "shared/build-cache:k"
        );
        assert_eq!(lock_name(&node, "build-cache", "k"), "build-cache:k");
        assert_eq!(
            lock_name(&at("/srv/store"), "build-cache", "k"),
            "build-cache:k"
        );
    }

    /// A memo through a job's token names no pipeline: the registry takes the token's.
    #[test]
    fn a_job_tokens_memo_names_no_pipeline() {
        let node = Registry::for_share(
            "reg.example".into(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let scoped = at_path(&node, "ci-build/gl/42/protected/all", Some(live_token())).unwrap();
        let (_, whose) = credential(&scoped).unwrap();
        assert_eq!(memo_pipeline(whose), Some(None));
        // The node's own token has no pipeline to name: no memo goes with it.
        assert_eq!(memo_pipeline(Whose::Node), None);
    }

    /// The bearer token `rg`'s requests carry now, and whose it is.
    fn bearer(rg: &Registry) -> (String, Whose) {
        match credential(rg).unwrap() {
            (Cred::Bearer { token }, whose) => (token, whose),
            _ => panic!("expected a bearer token"),
        }
    }

    /// Which credential each request carries: a live job token over everything; the
    /// section's own over the node's token; the node's token renewed for a client that read
    /// the one before, and an error once expired. A job's own content needs its token: past
    /// its expiry, an error rather than the node's token.
    #[test]
    fn a_request_takes_the_credential_its_purpose_allows() {
        let dir = crate::testtmp::root().join(format!("vk-cred-node-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let held = |token: &str, expires_at| {
            crate::registry_access::testutil::held(&dir, token, expires_at)
        };
        let mut rg = auth_registry("", None, None);
        rg.repo = "reg.example.com/ci".into();
        rg.node_access = Some(held("vkt_node", u64::MAX));
        assert_eq!(bearer(&rg), ("vkt_node".into(), Whose::Node));
        // Renewed: the next request sends the new one, through the same config and through a
        // lock client made before.
        // A client needs the process's crypto provider; another test may have installed it.
        let _ = vk_tls::install_default();
        let locks = Locks {
            rg: rg.clone(),
            base: lock_base(&rg).unwrap(),
            http: reqwest::Client::new(),
        };
        held("vkt_renewed", u64::MAX);
        assert_eq!(bearer(&rg).0, "vkt_renewed");
        assert_eq!(bearer(&locks.rg).0, "vkt_renewed");
        assert!(locks.client().is_some());
        // A guest's proxy never lends it.
        assert!(matches!(own_cred(&rg).unwrap(), Cred::None));
        assert_eq!(
            crate::oci::Creds::from_registry_own(&rg).unwrap().token,
            None
        );

        // A live job token wins, needed or not; the node's is never sent in its place.
        let ordinary = at_path(&rg, "images", Some(live_token())).unwrap();
        assert_eq!(bearer(&ordinary), ("vkt_x.y".into(), Whose::Job));
        let expired = crate::config::JobToken::new("vkt_old", vk_peer::now_secs());
        // An ordinary request past its expiry goes with the node's token...
        let ordinary = at_path(&rg, "images", Some(expired.clone())).unwrap();
        assert_eq!(bearer(&ordinary), ("vkt_renewed".into(), Whose::Node));
        // ...one for the job's own content fails.
        let scoped = at_path(&rg, "ci-pipeline/p/builds", Some(expired.required())).unwrap();
        let e = credential(&scoped).err().unwrap();
        assert!(format!("{e:#}").contains("job's registry token has expired"));

        // The section's own credential wins over the node's token.
        let token = dir.join("token");
        std::fs::write(&token, "own").unwrap();
        let mut own = rg.clone();
        own.token_file = Some(token);
        assert_eq!(bearer(&own), ("own".into(), Whose::Own));

        // Expired: an error naming what to do, never anonymous, and no lock client.
        held("vkt_late", vk_peer::now_secs());
        let e = credential(&rg).err().unwrap();
        assert!(format!("{e:#}").contains("reconnect the node"), "{e:#}");
        assert!(crate::oci::Creds::from_registry(&rg).is_err());
        assert!(locks.client().is_none());
        assert!(fail_client(&rg).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One request as the fake registry saw it.
    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        /// Path only, without the query string.
        path: String,
        /// Raw query string.
        query: String,
        authorization: Option<String>,
        accept_encoding: Option<String>,
        body: Vec<u8>,
    }

    /// Record requests and serve one scripted raw response per connection: an empty
    /// string closes without replying; others can truncate a body or set an upload
    /// `Location`. Serve one request per entry, then stop and refuse later connections.
    struct FakeServer {
        addr: std::net::SocketAddr,
        seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    }

    impl FakeServer {
        fn start(responses: Vec<String>) -> Self {
            Self::start_raw(responses.into_iter().map(String::into_bytes).collect())
        }

        /// [`FakeServer::start`] with responses that need not be text.
        fn start_raw(responses: Vec<Vec<u8>>) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorder = seen.clone();
            std::thread::spawn(move || {
                for response in responses {
                    let Ok((stream, _)) = listener.accept() else {
                        return;
                    };
                    let Some(request) = read_request(&stream) else {
                        return;
                    };
                    recorder.lock().unwrap().push(request);
                    // Best-effort: the client may disconnect after a parse error.
                    let mut stream = stream;
                    let _ = std::io::Write::write_all(&mut stream, &response);
                    let _ = std::io::Write::flush(&mut stream);
                }
            });
            FakeServer { addr, seen }
        }

        /// A well-formed HTTP response with the given status and body.
        fn reply(status: u16, body: &str) -> String {
            format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }

        /// `host:port`.
        fn authority(&self) -> String {
            self.addr.to_string()
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// Read an HTTP/1.1 request line, headers and body using Content-Length.
    fn read_request(stream: &std::net::TcpStream) -> Option<Seen> {
        use std::io::{BufRead, Read};
        let mut reader = std::io::BufReader::new(stream.try_clone().ok()?);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let mut parts = line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (target, String::new()),
        };
        let (mut length, mut authorization, mut accept_encoding) = (0, None, None);
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).ok()? == 0 || h.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = h.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().ok()?;
                } else if name.eq_ignore_ascii_case("authorization") {
                    authorization = Some(value.trim().to_string());
                } else if name.eq_ignore_ascii_case("accept-encoding") {
                    accept_encoding = Some(value.trim().to_string());
                }
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).ok()?;
        Some(Seen {
            method,
            path,
            query,
            authorization,
            accept_encoding,
            body,
        })
    }

    /// Plain-HTTP registry config without credentials.
    fn fake_registry(server: &FakeServer) -> Registry {
        Registry::for_share(
            format!("{}/repo", server.authority()),
            true,
            None,
            String::new(),
            None,
            None,
            None,
        )
    }

    fn install_crypto() {
        // Another test may already have installed the same provider.
        let _ = vk_tls::install_default();
    }

    /// The returned pair keeps the connection's local address unavailable to listeners.
    ///
    /// Linux routes 127.0.0.0/8 to lo. Give each test a distinct address because the
    /// process tracks down registries by authority. Reusing one could suppress retries
    /// after the first failure. Clients dial from 127.0.0.1, so even a matching source
    /// port cannot connect a client to itself.
    async fn unlistened() -> (
        std::net::SocketAddr,
        (tokio::net::TcpStream, std::net::TcpListener),
    ) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0x1_0000);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let ip = std::net::Ipv4Addr::from(0x7f00_0000 | (n & 0x00ff_ffff));
        let listener = std::net::TcpListener::bind((ip, 0)).unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((ip, 0).into()).unwrap();
        let held = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let addr = held.local_addr().unwrap();
        assert_eq!(addr.ip(), ip, "the held end has its own address");
        (addr, (held, listener))
    }

    /// A request to a port nothing listens on: refused, so lost in transit.
    async fn refused() -> reqwest::Error {
        let (addr, held) = unlistened().await;
        let err = reqwest::get(format!("http://{addr}/v2/"))
            .await
            .unwrap_err();
        drop(held);
        err
    }

    /// A TLS handshake the server hangs up on once it has read the ClientHello.
    async fn handshake_hung_up() -> reqwest::Error {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The whole record, so the close is a FIN and not a reset over unread bytes.
            let mut header = [0; 5];
            stream.read_exact(&mut header).unwrap();
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            stream.read_exact(&mut vec![0; len]).unwrap();
        });
        let err = reqwest::get(format!("https://{addr}/v2/"))
            .await
            .unwrap_err();
        server.join().unwrap();
        err
    }

    /// A refused connection and a truncated body are lost in transit; a connection closed
    /// before any answer, TLS handshake included, and a 503 or 429 are the registry turning
    /// the request away.
    #[test]
    fn transport_failures_and_back_pressure_are_told_apart() {
        install_crypto();
        block_on(async {
            let err = refused().await;
            assert_eq!(err.retry(), Retry::Transport, "{err:#}");

            let err = handshake_hung_up().await;
            assert!(err.is_connect(), "{err:#}");
            assert_eq!(err.retry(), Retry::Pressure, "{err:#}");

            let server = FakeServer::start(vec![
                "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nshort".into(),
            ]);
            let err = reqwest::get(format!("http://{}/", server.authority()))
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap_err();
            assert_eq!(err.retry(), Retry::Transport, "{err:#}");

            let server = FakeServer::start(vec![
                String::new(),
                FakeServer::reply(503, "busy"),
                FakeServer::reply(429, "slow down"),
            ]);
            let url = format!("http://{}/", server.authority());
            let err = reqwest::get(&url).await.unwrap_err();
            assert_eq!(err.retry(), Retry::Pressure, "{err:#}");
            let err = reqwest::get(&url).await.and_then(turned_away).unwrap_err();
            assert_eq!(err.retry(), Retry::Pressure, "{err:#}");
            let err = reqwest::get(&url).await.and_then(turned_away).unwrap_err();
            assert_eq!(err.retry(), Retry::Pressure, "{err:#}");
            let err = anyhow::Error::new(err).context("PUT blob");
            assert_eq!(err.retry(), Retry::Pressure, "{err:#}");
        });
        let server_error = |code| OciDistributionError::ServerError {
            code,
            url: "https://registry/v2/".into(),
            message: String::new(),
        };
        assert_eq!(server_error(503).retry(), Retry::Pressure);
        assert_eq!(server_error(429).retry(), Retry::Pressure);
        assert_eq!(server_error(500).retry(), Retry::Never);
        let envelope: OciEnvelope =
            serde_json::from_str(r#"{"errors":[{"code":"TOOMANYREQUESTS","message":""}]}"#)
                .unwrap();
        let too_many = OciDistributionError::RegistryError {
            envelope,
            url: "https://registry/v2/".into(),
        };
        assert_eq!(too_many.retry(), Retry::Pressure);
    }

    /// A certificate the client does not trust is final: the registry presents it again.
    #[test]
    fn an_untrusted_certificate_is_final() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        // vk-registry's test certificate for `localhost`, from a private CA no platform root
        // store trusts.
        const TLS_CERT: &[u8] = include_bytes!("../../vk-registry/src/testdata/tls-cert.pem");
        const TLS_KEY: &[u8] = include_bytes!("../../vk-registry/src/testdata/tls-key.pem");
        install_crypto();
        let certs = CertificateDer::pem_slice_iter(TLS_CERT)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(TLS_KEY).unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            // The handshake fails when the client rejects the certificate.
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    break;
                }
            }
        });
        block_on(async {
            let client = reqwest::Client::builder()
                .resolve("localhost", addr)
                .build()
                .unwrap();
            let err = client
                .get(format!("https://localhost:{}/v2/", addr.port()))
                .send()
                .await
                .unwrap_err();
            assert!(err.is_connect(), "{err:#}");
            assert_eq!(err.retry(), Retry::Never, "{err:#}");
            assert_eq!(
                OciDistributionError::RequestError(err).retry(),
                Retry::Never
            );
        });
        server.join().unwrap();
    }

    /// HTTP status errors, invalid JSON, invalid HTTP and malformed chunks are final.
    #[test]
    fn registry_answers_and_parse_errors_are_final() {
        install_crypto();
        block_on(async {
            let server = FakeServer::start(vec![
                FakeServer::reply(401, "denied"),
                FakeServer::reply(200, "not JSON"),
                FakeServer::reply(404, "unknown"),
            ]);
            let url = format!("http://{}/", server.authority());
            let status = reqwest::get(&url)
                .await
                .unwrap()
                .error_for_status()
                .unwrap_err();
            assert!(!status.retried(), "{status:#}");
            let json = reqwest::get(&url)
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap_err();
            assert!(!json.retried(), "{json:#}");
            let missing = reqwest::get(&url).await.and_then(turned_away).unwrap();
            assert_eq!(missing.status(), 404);

            let server = FakeServer::start(vec!["NOT HTTP\r\n\r\n".into()]);
            let protocol = reqwest::get(format!("http://{}/", server.authority()))
                .await
                .unwrap_err();
            assert!(!protocol.retried(), "{protocol:#}");

            let server = FakeServer::start(vec![
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\ninvalid-size\r\n".into(),
            ]);
            let framing = reqwest::get(format!("http://{}/", server.authority()))
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap_err();
            assert!(!framing.retried(), "{framing:#}");

            assert!(
                !OciDistributionError::UnauthorizedError {
                    url: "https://registry/v2/".into(),
                }
                .retried()
            );
        });
    }

    /// Delays short enough for a test.
    const TEST_BACKOFF: Backoff = Backoff {
        transport: Duration::from_millis(2),
        transport_budget: Duration::from_secs(1),
        long: Duration::from_millis(4),
        pressure: Duration::from_millis(1),
        cap: Duration::from_millis(4),
        budget: Duration::from_millis(500),
    };

    /// Use a paused clock so only backoff delays spend the retry budget. The higher
    /// cap keeps these tests to dozens of attempts even with [`TEST_BACKOFF`]'s
    /// short initial delays.
    const SPENT_BACKOFF: Backoff = Backoff {
        transport_budget: Duration::from_secs(3),
        budget: Duration::from_secs(3),
        cap: Duration::from_millis(100),
        ..TEST_BACKOFF
    };

    /// [`TEST_BACKOFF`] for a case that succeeds after a few failures: a budget no loaded host
    /// spends on them, since the case is about the retries, not about running out of time.
    const ROOMY_BACKOFF: Backoff = Backoff {
        transport_budget: Duration::from_secs(60),
        budget: Duration::from_secs(60),
        ..TEST_BACKOFF
    };

    /// Retry transport failures for their budget; registry errors are final.
    #[tokio::test(start_paused = true)]
    async fn transfer_retry_repeats_transport_failures_only() {
        use std::sync::atomic::{AtomicU32, Ordering};
        install_crypto();
        let lost = || async { OciDistributionError::RequestError(refused().await) };
        // Two transport failures, then the answer.
        let calls = AtomicU32::new(0);
        let got = retry_transfer("probe", &ROOMY_BACKOFF, || {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            async move {
                if n < 3 {
                    return Err(lost().await);
                }
                Ok(n)
            }
        })
        .await
        .unwrap();
        assert_eq!(got, 3);

        // Return the last error once the budget is spent.
        calls.store(0, Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        let err = retry_transfer("probe", &SPENT_BACKOFF, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(lost().await) }
        })
        .await
        .unwrap_err();
        assert_eq!(err.retry(), Retry::Transport);
        assert!(calls.load(Ordering::Relaxed) > 1);
        assert!(
            start.elapsed() > SPENT_BACKOFF.transport_budget - SPENT_BACKOFF.cap,
            "{:?}",
            start.elapsed()
        );

        // A registry answer is final on the first attempt.
        calls.store(0, Ordering::Relaxed);
        let err = retry_transfer("probe", &TEST_BACKOFF, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async {
                Err::<(), _>(OciDistributionError::UnauthorizedError {
                    url: "https://registry/v2/".into(),
                })
            }
        })
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OciDistributionError::UnauthorizedError { .. }
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// Retry refusals until success or budget exhaustion, then return the last response
    /// unchanged rather than converting it to an error.
    #[tokio::test(start_paused = true)]
    async fn a_request_turned_away_is_retried_then_returned_as_answered() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicU32, Ordering};
        install_crypto();
        // Answers each connection 503, but 200 from the `ok_from`th on.
        let serve = |ok_from: u32| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let served = std::sync::Arc::new(AtomicU32::new(0));
            let counted = served.clone();
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { break };
                    let mut buf = [0u8; 4096];
                    let _ = conn.read(&mut buf);
                    let n = counted.fetch_add(1, Ordering::Relaxed) + 1;
                    let answer: &[u8] = if n >= ok_from {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\n\
                          Content-Length: 4\r\nConnection: close\r\n\r\nbusy"
                    };
                    let _ = conn.write_all(answer);
                }
            });
            (format!("http://{addr}/v2/"), served)
        };
        let client = reqwest::Client::new();
        let (url, served) = serve(3);
        let resp = request_retry("probe", &ROOMY_BACKOFF, || client.get(&url).send())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(served.load(Ordering::Relaxed), 3);

        let (url, served) = serve(u32::MAX);
        let resp = request_retry("probe", &SPENT_BACKOFF, || client.get(&url).send())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 503);
        assert_eq!(resp.text().await.unwrap(), "busy");
        assert!(served.load(Ordering::Relaxed) > 1);
    }

    /// After a registry stays unreachable for a whole budget, further requests temporarily
    /// stop at their first failure. Requests to other registries still retry.
    #[tokio::test(start_paused = true)]
    async fn a_registry_not_reached_is_not_waited_for_again() {
        use std::sync::atomic::{AtomicU32, Ordering};
        install_crypto();
        let (addr, held) = unlistened().await;
        let url = format!("http://{addr}/v2/");
        let calls = AtomicU32::new(0);
        let fail = || {
            calls.fetch_add(1, Ordering::Relaxed);
            let url = &url;
            async move { Err::<(), _>(reqwest::get(url).await.unwrap_err()) }
        };
        let err = retry_transfer("probe", &SPENT_BACKOFF, fail)
            .await
            .unwrap_err();
        assert!(!err.connected(), "{err:#}");
        assert!(calls.load(Ordering::Relaxed) > 1);
        assert!(down_since(&err.authority().unwrap()).is_some(), "{err:#}");

        calls.store(0, Ordering::Relaxed);
        retry_transfer("probe", &TEST_BACKOFF, fail)
            .await
            .unwrap_err();
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Wrapped as the callers wrap it, it names the same registry.
        let err = OciDistributionError::RequestError(reqwest::get(&url).await.unwrap_err());
        assert_eq!(err.authority(), Some(format!("http://{addr}")));
        let err = anyhow::Error::new(err).context("pulling");
        assert!(err.authority().is_some_and(|a| down_since(&a).is_some()));

        // Another registry is retried still.
        calls.store(0, Ordering::Relaxed);
        retry_transfer("probe", &SPENT_BACKOFF, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(refused().await) }
        })
        .await
        .unwrap_err();
        assert!(calls.load(Ordering::Relaxed) > 1);

        // A connection made to it again forgets it was down.
        let authority = err.authority().unwrap();
        mark_up(&authority);
        assert!(down_since(&authority).is_none());
        drop(held);
    }

    /// A registry lost to transport failures — restarting, refusing connections then cutting
    /// those it took — is retried for 90 s, the delays growing to 20 s, and no longer.
    #[tokio::test(start_paused = true)]
    async fn transport_failures_are_retried_for_their_budget() {
        use std::sync::atomic::{AtomicU32, Ordering};
        /// A failure in transit, on a connection made (`Lost(true)`) or not.
        #[derive(Debug)]
        struct Lost(bool);
        impl std::fmt::Display for Lost {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("connection lost")
            }
        }
        impl Transport for Lost {
            fn retry(&self) -> Retry {
                Retry::Transport
            }
            fn connected(&self) -> bool {
                self.0
            }
        }
        let backoff = &TRANSFER_BACKOFF;
        // A minute down, then back.
        let start = tokio::time::Instant::now();
        let got = retry_transfer("probe", backoff, || async move {
            if start.elapsed() < Duration::from_secs(60) {
                Err(Lost(false))
            } else {
                Ok(())
            }
        })
        .await;
        assert!(got.is_ok());

        let calls = AtomicU32::new(0);
        let start = tokio::time::Instant::now();
        retry_transfer("probe", backoff, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(Lost(false)) }
        })
        .await
        .unwrap_err();
        let took = start.elapsed();
        assert!(
            took > backoff.transport_budget - backoff.cap
                && took <= backoff.transport_budget + Duration::from_millis(1),
            "{took:?}"
        );
        // Delays of 1-2, 2-4, 4-8 and 8-16 s, then 10-20 s.
        let n = calls.load(Ordering::Relaxed);
        assert!((5..=12).contains(&n), "{n} attempts in {took:?}");

        // A transfer cut after streaming for longer than the budget is still retried.
        calls.store(0, Ordering::Relaxed);
        let got = retry_transfer("probe", backoff, || {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            async move {
                if n == 1 {
                    tokio::time::sleep(Duration::from_secs(100)).await;
                    Err(Lost(true))
                } else {
                    Ok(n)
                }
            }
        })
        .await;
        assert_eq!(got.ok(), Some(2));

        // Repeated long failures are bounded: the first starts the budget, the next
        // LONG_RESTARTS restart it, and the following failure exhausts it.
        calls.store(0, Ordering::Relaxed);
        retry_transfer("probe", backoff, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async {
                tokio::time::sleep(Duration::from_secs(100)).await;
                Err::<(), _>(Lost(true))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(calls.load(Ordering::Relaxed), LONG_RESTARTS + 2);

        // A slow failed connection attempt is not an interrupted transfer and resets no budget.
        calls.store(0, Ordering::Relaxed);
        retry_transfer("probe", backoff, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async {
                tokio::time::sleep(Duration::from_secs(100)).await;
                Err::<(), _>(Lost(false))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// Back-pressure is retried until the budget is spent and no longer.
    #[tokio::test(start_paused = true)]
    async fn back_pressure_is_retried_for_the_budget() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let busy = || OciDistributionError::ServerError {
            code: 503,
            url: "https://registry/v2/".into(),
            message: String::new(),
        };
        let backoff = &TRANSFER_BACKOFF;
        let calls = AtomicU32::new(0);
        let got = retry_transfer("probe", backoff, || {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            async move { if n < 8 { Err(busy()) } else { Ok(n) } }
        })
        .await
        .unwrap();
        assert_eq!(got, 8);

        calls.store(0, Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        let err = retry_transfer("probe", backoff, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(busy()) }
        })
        .await
        .unwrap_err();
        let took = start.elapsed();
        assert_eq!(err.retry(), Retry::Pressure);
        // It stops before a delay that would end past the budget, so less than `cap` short
        // of it; the paused clock rounds a sleep up to the millisecond.
        assert!(
            took > backoff.budget - backoff.cap
                && took <= backoff.budget + Duration::from_millis(1),
            "{took:?}"
        );
        // Delays of 1-2, 2-4, 4-8 and 8-16 s, then 10-20 s: 11 to 20 of them fit.
        let n = calls.load(Ordering::Relaxed);
        assert!((12..=21).contains(&n), "{n} attempts in {took:?}");
    }

    /// A delay is drawn from the upper half of its value.
    #[test]
    fn jitter_stays_in_the_upper_half() {
        let d = Duration::from_secs(8);
        let draws: Vec<Duration> = (0..1000).map(|_| jitter(d)).collect();
        assert!(draws.iter().all(|j| *j >= d / 2 && *j < d), "{draws:?}");
        assert!(draws.iter().any(|j| *j != draws[0]));
    }

    /// A pull turned away — its connection closed unanswered, then a 503 — is retried until
    /// the blob arrives; a 404 is not retried.
    #[tokio::test(start_paused = true)]
    async fn a_blob_pull_waits_out_a_busy_registry() {
        install_crypto();
        let layer = chunk_descriptor(CHUNK_MEDIA_TYPE, &sha256_hex(b"complete"), 8, 0, 8);
        let server = FakeServer::start(vec![
            String::new(),
            FakeServer::reply(
                503,
                r#"{"errors":[{"code":"TOOMANYREQUESTS","message":""}]}"#,
            ),
            FakeServer::reply(200, "complete"),
        ]);
        let rg = fake_registry(&server);
        let (oci, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let body = pull_blob_bytes(&oci, &image, &layer, MAX_CHUNK_BLOB)
            .await
            .unwrap();
        assert_eq!(body, b"complete");
        assert_eq!(server.seen().len(), 3);

        let server = FakeServer::start(vec![FakeServer::reply(
            404,
            r#"{"errors":[{"code":"BLOB_UNKNOWN","message":""}]}"#,
        )]);
        let rg = fake_registry(&server);
        let (oci, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let err = pull_blob_bytes(&oci, &image, &layer, MAX_CHUNK_BLOB)
            .await
            .unwrap_err();
        assert!(!err.retried(), "{err:#}");
        assert_eq!(server.seen().len(), 1);
    }

    /// A registry that turns oci-client's `/v2/` probe away is waited out before the first
    /// request, which then carries the credentials instead of going out anonymously.
    #[tokio::test(start_paused = true)]
    async fn the_auth_probe_waits_out_a_busy_registry() {
        install_crypto();
        let dir = retry_tmpdir("auth-probe");
        std::fs::create_dir_all(&dir).unwrap();
        let password = dir.join("password");
        std::fs::write(&password, "p").unwrap();
        let digest = sha256_hex(b"manifest");
        let server = FakeServer::start(vec![
            String::new(),
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"vk\"\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
                .into(),
            format!(
                "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {digest}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            ),
        ]);
        let rg = Registry::for_share(
            format!("{}/repo", server.authority()),
            true,
            None,
            "u".into(),
            Some(password),
            None,
            None,
        );
        let got = inspect_async(&rg, "app", &Reference::Tag("v1".into())).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.unwrap(), digest);
        let seen = server.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(
            (seen[1].method.as_str(), seen[1].path.as_str()),
            ("GET", "/v2/")
        );
        assert_eq!(seen[2].method, "HEAD");
        // `u:p`
        assert_eq!(seen[2].authorization.as_deref(), Some("Basic dTpw"));
    }

    /// Recording a stage reads and writes its manifest through a busy registry: each request
    /// turned away with a 503 is retried, and the manifest's bytes go back unchanged.
    #[tokio::test(start_paused = true)]
    async fn recording_a_stage_waits_out_a_busy_registry() {
        install_crypto();
        let dir = retry_tmpdir("record-stage");
        std::fs::create_dir_all(&dir).unwrap();
        // A bearer token needs no `/v2/` probe, so every request below is a manifest's.
        let token = dir.join("token");
        std::fs::write(&token, "t").unwrap();
        let manifest =
            r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let digest = sha256_hex(manifest.as_bytes());
        let busy = FakeServer::reply(503, "busy");
        let server = FakeServer::start(vec![
            busy.clone(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{manifest}",
                manifest.len()
            ),
            busy,
            format!(
                "HTTP/1.1 201 Created\r\nLocation: /v2/build-cache/manifests/{digest}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ]);
        let rg = Registry::for_share(
            format!("{}/repo", server.authority()),
            true,
            None,
            String::new(),
            None,
            Some(token),
            None,
        );
        let got = retag_async(&rg, "build-cache", &digest, "stage-x").await;
        let _ = std::fs::remove_dir_all(&dir);
        got.unwrap();
        let seen = server.seen();
        let requests: Vec<_> = seen.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(requests, ["GET", "GET", "PUT", "PUT"]);
        assert_eq!(seen[3].body, manifest.as_bytes());
    }

    /// A chunk is held to its descriptor: exactly its length once decompressed, at most a
    /// chunk's size, inside the image. A frame that inflates past it is cut off, not held.
    #[test]
    fn a_chunk_is_held_to_what_its_descriptor_claims() {
        let raw = vec![5u8; 4096];
        let frame = zstd::encode_all(&raw[..], 3).unwrap();
        let desc = |offset, len| chunk_descriptor(CHUNK_MEDIA_TYPE, "sha256:x", 1, offset, len);
        let pool = Arc::new(ChunkPool::default());
        let chunk = |layer: &OciDescriptor, blob: &[u8], compressed, total| {
            pool.place(layer, blob, compressed, total, |offset, raw| {
                Ok((offset, raw.to_vec()))
            })
        };
        assert_eq!(
            chunk(&desc(8192, 4096), &frame, true, 1 << 20).unwrap(),
            (8192, raw.clone())
        );
        // Inflates past its length (a bomb, as far as this reader can tell): refused.
        assert!(chunk(&desc(0, 100), &frame, true, 1 << 20).is_err());
        // Short of it: refused.
        assert!(chunk(&desc(0, 8192), &frame, true, 1 << 20).is_err());
        // Empty, outside the image, or larger than any chunk: refused.
        assert!(chunk(&desc(4096, 0), &[], false, 1 << 20).is_err());
        assert!(chunk(&desc((1 << 20) - 10, 4096), &frame, true, 1 << 20).is_err());
        assert!(chunk(&desc(u64::MAX - 1, 4096), &frame, true, u64::MAX).is_err());
        let huge = CDC_MAX as u64 + 1;
        assert!(chunk(&desc(0, huge), &[0; 1], false, u64::MAX).is_err());
        // A raw chunk supplies its own bytes and must match its declared length.
        let other = vec![6u8; 4096];
        assert_eq!(
            chunk(&desc(0, 4096), &other, false, 1 << 20).unwrap(),
            (0, other.clone())
        );
        assert!(chunk(&desc(0, 4095), &raw, false, 1 << 20).is_err());
        // A frame declaring another length is refused before it is decoded.
        let sized = zstd_with_size(&raw).unwrap();
        let err = chunk(&desc(0, 4097), &sized, true, 1 << 20).unwrap_err();
        assert!(
            format!("{err:#}").contains("declares 4096 bytes"),
            "{err:#}"
        );
        // A rejected frame leaves no bytes in the next decoded chunk.
        let longer = zstd::encode_all(&[7u8; 8192][..], 3).unwrap();
        assert!(chunk(&desc(0, 4096), &longer, true, 1 << 20).is_err());
        assert_eq!(
            chunk(&desc(0, 4096), &frame, true, 1 << 20).unwrap(),
            (0, raw.clone())
        );
    }

    /// Successive compressed chunks reuse one buffer capped at `CDC_MAX + 1` bytes. Raw
    /// chunks bypass the pool.
    #[test]
    fn chunk_pool_reuses_buffers_within_a_chunks_size() {
        let desc = |len| chunk_descriptor(CHUNK_MEDIA_TYPE, "sha256:x", 1, 0, len);
        let pool = Arc::new(ChunkPool::default());
        let capacities = || pool.idle_capacities(chunks::Class::Decoded);
        let total = CDC_MAX as u64;
        let decode = |blob: &[u8], compressed, len: usize| {
            pool.place(&desc(len as u64), blob, compressed, total, |_, raw| {
                Ok(raw.to_vec())
            })
        };
        let raw = compressible(70_000, 1);
        assert_eq!(decode(&raw, false, raw.len()).unwrap(), raw);
        assert_eq!(capacities(), [0usize; 0]);
        let frame = zstd_chunk_frame(&raw).unwrap();
        assert_eq!(decode(&frame, true, raw.len()).unwrap(), raw);
        let held = capacities();
        assert_eq!(held.len(), 1);
        assert!((raw.len()..=CDC_MAX + 1).contains(&held[0]));
        // A smaller compressed chunk and a raw chunk leave capacity unchanged.
        let small = compressible(300, 2);
        let small_frame = zstd_chunk_frame(&small).unwrap();
        assert_eq!(decode(&small_frame, true, small.len()).unwrap(), small);
        assert_eq!(decode(&small, false, small.len()).unwrap(), small);
        assert_eq!(capacities(), held);
        // The pool retains the buffer after both a one-byte overrun and a valid full-size
        // chunk.
        let full = compressible(CDC_MAX, 3);
        let full_frame = zstd_chunk_frame(&full).unwrap();
        assert!(decode(&full_frame, true, CDC_MAX - 1).is_err());
        // A buffer that had grown further would not have been kept.
        let held = capacities();
        assert_eq!(held.len(), 1);
        assert!((CDC_MAX..=CDC_MAX + 1).contains(&held[0]));
        assert_eq!(decode(&full_frame, true, CDC_MAX).unwrap(), full);
        assert_eq!(capacities().len(), 1);
    }

    /// An error or panic cancels stalled downloads before returning. At most
    /// [`RESTORE_CONCURRENCY`] tasks start in either case.
    #[test]
    fn the_first_chunk_failure_cancels_the_other_chunk_tasks() {
        use std::sync::atomic::AtomicUsize;
        struct Live(Arc<AtomicUsize>);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        for (how, says) in [("fails", "chunk 3 failed"), ("panics", "panicked")] {
            let (started, live) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let tasks = (0..4 * RESTORE_CONCURRENCY).map(|i| {
                let (started, live) = (Arc::clone(&started), Arc::clone(&live));
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    live.fetch_add(1, Ordering::SeqCst);
                    let _live = Live(live);
                    if i != 3 {
                        std::future::pending::<()>().await;
                    }
                    // Let the other downloads start before this task fails.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    match how {
                        "fails" => bail!("chunk 3 failed"),
                        _ => panic!("chunk 3"),
                    }
                }
            });
            let err = block_on(async {
                tokio::time::timeout(Duration::from_secs(60), spawn_chunks(tasks, |()| {})).await
            })
            .expect("the restore does not wait for the stalled downloads")
            .unwrap_err();
            assert!(format!("{err:#}").contains(says), "{how}: {err:#}");
            assert_eq!(live.load(Ordering::SeqCst), 0, "{how}: tasks left running");
            assert!(
                started.load(Ordering::SeqCst) <= RESTORE_CONCURRENCY,
                "{how}"
            );
        }
    }

    /// Touching chunks pass, in any order; overlapping ones, or one past the image, don't.
    #[test]
    fn chunks_that_overlap_are_refused() {
        let chunk = |offset, length| {
            let digest = sha256_hex(b"chunk");
            chunk_descriptor(CHUNK_MEDIA_TYPE_RAW, &digest, 1, offset, length)
        };
        let check = |first| check_placed(&[chunk(100, 50), chunk(0, first)], 150);
        check(100).unwrap();
        let err = check(101).unwrap_err();
        assert!(format!("{err:#}").contains("overlap"), "{err:#}");
        assert!(check_placed(&[chunk(100, 51)], 150).is_err());
    }

    /// A blob's declared size is a claim against a bound, never an allocation.
    #[test]
    fn a_blob_declaring_more_than_its_bound_is_refused_unpulled() {
        let mut layer = chunk_descriptor(CHUNK_MEDIA_TYPE, "sha256:x", i64::MAX, 0, 1);
        assert!(check_blob_size(&layer, MAX_CHUNK_BLOB).is_err());
        layer.size = -1;
        assert!(check_blob_size(&layer, MAX_CHUNK_BLOB).is_err());
        layer.size = 100;
        assert!(check_blob_size(&layer, MAX_CHUNK_BLOB).is_ok());
    }

    /// The writer under a pull stops at its bound, whatever the stream says.
    #[test]
    fn a_capped_writer_refuses_bytes_past_its_bound() {
        use tokio::io::AsyncWriteExt;
        let mut w = Capped::new(Vec::new(), 8);
        block_on(async {
            w.write_all(b"12345678").await.unwrap();
            assert!(w.write_all(b"9").await.is_err());
        });
        assert_eq!(w.inner, b"12345678");
    }

    /// Reject oversized streams to memory or a file without retrying the identical response.
    #[test]
    fn a_blob_streaming_past_its_bound_is_refused() {
        install_crypto();
        let body = "0123456789abcdef";
        let layer = chunk_descriptor(CHUNK_MEDIA_TYPE, &sha256_hex(body.as_bytes()), 8, 0, 8);
        let serve = || {
            let server = FakeServer::start(vec![FakeServer::reply(200, body); 2]);
            let rg = fake_registry(&server);
            let (client, _auth) = client(&rg).unwrap();
            let image = make_ref(&rg, "repo", "tag").unwrap();
            (server, client, image)
        };

        let (server, oci, image) = serve();
        let err = block_on(pull_blob_bytes(&oci, &image, &layer, 8)).unwrap_err();
        assert!(
            format!("{err:#}").contains("larger than accepted"),
            "{err:#}"
        );
        assert_eq!(server.seen().len(), 1);

        let dir = crate::testtmp::root().join(format!("vk-capped-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (server, oci, image) = serve();
        let path = dir.join("vmlinuz");
        let file = std::fs::File::create(&path).unwrap();
        let err = block_on(pull_blob_into(&oci, &image, &layer, &file, 8)).unwrap_err();
        assert!(
            format!("{err:#}").contains("larger than accepted"),
            "{err:#}"
        );
        assert_eq!(server.seen().len(), 1);
        assert!(std::fs::metadata(&path).unwrap().len() <= 8);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Discard a truncated blob's partial body and return the complete retry response.
    #[test]
    fn a_blob_retry_discards_the_partial_body() {
        install_crypto();
        let server = FakeServer::start(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\npart".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ncomplete".into(),
        ]);
        let rg = fake_registry(&server);
        let (client, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let layer = chunk_descriptor(CHUNK_MEDIA_TYPE, &sha256_hex(b"complete"), 8, 0, 8);
        let body = block_on(pull_blob_bytes(&client, &image, &layer, MAX_CHUNK_BLOB)).unwrap();
        assert_eq!(body, b"complete");
        let seen = server.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].path, seen[1].path);
    }

    /// A 200 carrying `body`, after `headers` (each ending in CRLF).
    fn blob_reply(headers: &str, body: &[u8]) -> Vec<u8> {
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        reply.extend_from_slice(body);
        reply
    }

    const ZSTD_BODY: &str = "Content-Encoding: zstd\r\n";

    /// A raw-digest chunk descriptor for `raw`, `len` bytes long by its annotation.
    fn raw_chunk(raw: &[u8], len: usize) -> OciDescriptor {
        chunk_descriptor(
            CHUNK_MEDIA_TYPE_RAW,
            &sha256_hex(raw),
            raw.len() as i64,
            0,
            len as u64,
        )
    }

    /// The codec directory of `codec` in the chunk cache at `cache`.
    fn chunk_codec_dir(cache: &Path, codec: u8) -> PathBuf {
        let [zstd, raw, _] = chunk_cache_dirs(cache);
        if codec == VK_RO_IMG_CODEC_ZSTD {
            zstd
        } else {
            raw
        }
    }

    /// Where the chunk `hex` is published in the chunk cache at `cache`.
    fn chunk_path(cache: &Path, codec: u8, hex: &str) -> PathBuf {
        vk_registry::shard_path(&chunk_codec_dir(cache, codec), hex)
    }

    /// The layout file of the chunk cache at `cache`.
    fn chunk_mark(cache: &Path) -> PathBuf {
        cache.join("blobs").join(vk_registry::layout::LAYOUT_FILE)
    }

    /// A new handle on the chunk cache at `cache`, a tier's `chunks`.
    fn chunk_cache(cache: &Path) -> ChunkCache {
        ChunkCache::create(cache.parent().unwrap()).unwrap()
    }

    /// [`ChunkCache::find`] through a new handle on the cache at `cache`, by path.
    fn find_cached_chunk(
        cache: &Path,
        hex: &str,
        layer: &OciDescriptor,
    ) -> Result<Option<(u8, PathBuf)>> {
        let found = chunk_cache(cache).find(hex, layer)?;
        Ok(found.map(|(codec, chunk)| (codec, PathBuf::from(chunk.to_string()))))
    }

    /// [`ChunkCache::publish`] through a new handle on the cache at `cache`.
    fn publish_chunk(cache: &Path, hex: &str, codec: u8, wire: &[u8]) -> Result<()> {
        chunk_cache(cache).publish(hex, codec, wire).map(drop)
    }

    /// Cache codec, verified bytes, and whether the wire bytes encode a raw-digest chunk.
    type Kept = (u8, bytes::Bytes, bool);

    /// Download `layer` from a fake registry answering `replies`, then keep it in a cache.
    /// Returns what arrived (or why not), the registry's requests, the pool's decodes and
    /// the cache directory.
    fn fetch_from(
        replies: Vec<Vec<u8>>,
        layer: &OciDescriptor,
        tag: &str,
    ) -> (Result<Kept>, Vec<Seen>, u64, PathBuf) {
        install_crypto();
        let server = FakeServer::start_raw(replies);
        let rg = fake_registry(&server);
        let (client, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let pool = Arc::new(ChunkPool::default());
        let cache = retry_tmpdir(tag).join("chunks");
        let (_, len) = chunk_placement(layer).unwrap();
        let got = block_on(async {
            let received = receive_chunk(&client, &image, layer, len, &pool).await?;
            let codec = stored_codec(layer, &received);
            let hex = image::digest_hex(&layer.digest)?;
            publish_chunk(&cache, hex, codec, &received.wire)?;
            anyhow::Ok((codec, received.canonical, received.zstd))
        });
        (got, server.seen(), pool.decodes(), cache)
    }

    /// A raw-digest GET offers zstd and verifies the raw bytes. Cache only the frame if the
    /// registry honors the offer, or only the raw bytes if it sends them unencoded.
    #[test]
    fn a_chunk_is_kept_as_received_and_verified_on_its_bytes() {
        let raw = compressible(70_000, 7);
        let frame = zstd_with_size(&raw).unwrap();
        let layer = raw_chunk(&raw, raw.len());
        let hex = &layer.digest[7..];

        let (got, seen, decodes, cache) =
            fetch_from(vec![blob_reply(ZSTD_BODY, &frame)], &layer, "chunk-zstd");
        let (codec, canonical, zstd) = got.unwrap();
        assert_eq!((codec, zstd, decodes), (VK_RO_IMG_CODEC_ZSTD, true, 1));
        assert!(canonical == raw);
        assert_eq!(seen[0].accept_encoding.as_deref(), Some("zstd"));
        let kept = std::fs::read(chunk_path(&cache, VK_RO_IMG_CODEC_ZSTD, hex));
        assert!(kept.unwrap() == frame);
        assert!(!chunk_codec_dir(&cache, VK_RO_IMG_CODEC_RAW).exists());
        std::fs::remove_dir_all(cache).unwrap();

        let (got, seen, decodes, cache) =
            fetch_from(vec![blob_reply("", &raw)], &layer, "chunk-identity");
        let (codec, canonical, zstd) = got.unwrap();
        assert_eq!((codec, zstd, decodes), (VK_RO_IMG_CODEC_RAW, false, 0));
        assert!(canonical == raw);
        assert_eq!(seen[0].accept_encoding.as_deref(), Some("zstd"));
        let kept = std::fs::read(chunk_path(&cache, VK_RO_IMG_CODEC_RAW, hex));
        assert!(kept.unwrap() == raw);
        std::fs::remove_dir_all(cache).unwrap();

        // A frame digest names the inner frame. Decode only an outer zstd encoding.
        let size = frame.len() as i64;
        let layer = chunk_descriptor(CHUNK_MEDIA_TYPE, &sha256_hex(&frame), size, 0, 70_000);
        let hex = &layer.digest[7..];
        let again = zstd_with_size(&frame).unwrap();
        for (reply, decoded) in [
            (blob_reply("", &frame), 0),
            (blob_reply(ZSTD_BODY, &again), 1),
        ] {
            let (got, seen, decodes, cache) = fetch_from(vec![reply], &layer, "chunk-frame");
            let (codec, canonical, zstd) = got.unwrap();
            assert_eq!(
                (codec, zstd, decodes),
                (VK_RO_IMG_CODEC_ZSTD, false, decoded)
            );
            assert!(canonical == frame);
            assert_eq!(seen[0].accept_encoding.as_deref(), Some("zstd"));
            let kept = std::fs::read(chunk_path(&cache, VK_RO_IMG_CODEC_ZSTD, hex));
            assert!(kept.unwrap() == frame);
            std::fs::remove_dir_all(cache).unwrap();
        }
    }

    /// Reject wrong bytes at the right length, a conflicting frame length before decode,
    /// unsupported or stacked encodings, partial responses, and bodies over their size cap.
    /// Retry a truncated transfer.
    #[test]
    fn a_chunk_download_refuses_what_it_cannot_verify() {
        let raw = compressible(70_000, 8);
        let frame = zstd_with_size(&raw).unwrap();
        let layer = raw_chunk(&raw, raw.len());
        let mut other = raw.clone();
        other[100] ^= 1;
        let partial = |body: &[u8]| {
            let mut reply = blob_reply("", body);
            reply[9..15].copy_from_slice(b"206 OK");
            reply
        };
        let longer = raw_chunk(&raw, raw.len() + 1);
        let huge = vec![0u8; MAX_CHUNK_BLOB as usize + 1];
        let cases: [(&str, &OciDescriptor, Vec<u8>, &str, u64); 7] = [
            (
                "other bytes",
                &layer,
                blob_reply(ZSTD_BODY, &zstd_with_size(&other).unwrap()),
                "digest",
                1,
            ),
            (
                "declared length",
                &longer,
                blob_reply(ZSTD_BODY, &frame),
                "declares 70000 bytes, not 70001",
                0,
            ),
            (
                "gzip",
                &layer,
                blob_reply("Content-Encoding: gzip\r\n", &raw),
                "unsupported Content-Encoding",
                0,
            ),
            (
                "stacked encodings",
                &layer,
                blob_reply(&format!("{ZSTD_BODY}Content-Encoding: gzip\r\n"), &frame),
                "unsupported Content-Encoding",
                0,
            ),
            ("partial", &layer, partial(&raw), "206", 0),
            (
                "longer",
                &layer,
                blob_reply("", &[&raw[..], b"x"].concat()),
                "over 70000 bytes",
                0,
            ),
            (
                "huge",
                &layer,
                blob_reply(ZSTD_BODY, &huge),
                "over 33554432 bytes",
                0,
            ),
        ];
        for (what, layer, reply, says, decoded) in cases {
            let (got, seen, decodes, _) = fetch_from(vec![reply], layer, "chunk-refused");
            let err = format!("{:#}", got.err().unwrap());
            assert!(err.contains(says), "{what}: {err}");
            assert_eq!((seen.len(), decodes), (1, decoded), "{what}");
        }

        let mut cut = blob_reply(ZSTD_BODY, &frame);
        cut.truncate(cut.len() - frame.len() / 2);
        let (got, seen, decodes, cache) = fetch_from(
            vec![cut, blob_reply(ZSTD_BODY, &frame)],
            &layer,
            "chunk-cut",
        );
        assert!(got.unwrap().1 == raw);
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter()
                .all(|r| r.accept_encoding.as_deref() == Some("zstd"))
        );
        assert_eq!(decodes, 1, "the cut body is not decoded");
        std::fs::remove_dir_all(cache).unwrap();
    }

    /// Behind a token challenge, the chunk GET carries the token and the offer; the token
    /// request carries neither. An alternate URL the descriptor names gets the offer but no
    /// registry credential.
    #[test]
    fn a_chunk_download_negotiates_behind_a_token_and_at_an_alternate_url() {
        install_crypto();
        let raw = compressible(70_000, 9);
        let frame = zstd_with_size(&raw).unwrap();
        let alternate = FakeServer::start_raw(vec![blob_reply(ZSTD_BODY, &frame)]);
        let mut layer = raw_chunk(&raw, raw.len());
        layer.urls = Some(vec![format!(
            "http://{}/mirror/chunk",
            alternate.authority()
        )]);
        let token =
            FakeServer::start_raw(vec![FakeServer::reply(200, r#"{"token":"tok"}"#).into()]);
        let registry = FakeServer::start_raw(vec![
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{}/token\",\
                 service=\"vk\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                token.authority()
            )
            .into_bytes(),
            FakeServer::reply(404, r#"{"errors":[{"code":"BLOB_UNKNOWN","message":""}]}"#)
                .into_bytes(),
        ]);
        let rg = fake_registry(&registry);
        let (client, auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let pool = Arc::new(ChunkPool::default());
        let received = block_on(async {
            authenticate(&client, &image, &auth, &[RegistryOperation::Pull]).await?;
            receive_chunk(&client, &image, &layer, raw.len() as u64, &pool).await
        })
        .unwrap();
        assert!(received.zstd && received.wire == frame && received.canonical == raw);
        let seen = token.seen();
        assert_eq!(
            (seen[0].path.as_str(), seen[0].accept_encoding.as_deref()),
            ("/token", None)
        );
        let seen = registry.seen();
        let paths: Vec<_> = seen.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/v2/", &format!("/v2/repo/repo/blobs/{}", layer.digest)]
        );
        assert_eq!(seen[0].accept_encoding, None);
        assert_eq!(seen[1].accept_encoding.as_deref(), Some("zstd"));
        assert_eq!(seen[1].authorization.as_deref(), Some("Bearer tok"));
        let seen = alternate.seen();
        assert_eq!(seen[0].path, "/mirror/chunk");
        assert_eq!(seen[0].accept_encoding.as_deref(), Some("zstd"));
        assert_eq!(seen[0].authorization, None);
    }

    /// Supplies zeros before the injected read error. A retry panics so the test cannot spin.
    struct FailsAfter {
        left: usize,
        failed: bool,
    }

    impl Read for FailsAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(!self.failed, "read again after a failed read");
            let n = buf.len().min(self.left);
            if n == 0 {
                self.failed = true;
                return Err(std::io::Error::other("the disk is gone"));
            }
            buf[..n].fill(0);
            self.left -= n;
            Ok(n)
        }
    }

    #[test]
    fn a_region_read_error_fails_the_push() {
        install_crypto();
        let server = FakeServer::start(Vec::new());
        let rg = fake_registry(&server);
        let (client, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        // The chunker fills CDC_MAX bytes before cutting. The first chunk is all
        // zeros and needs no upload before the read fails.
        let reader = Box::new(FailsAfter {
            left: CDC_MAX + CDC_MAX / 2,
            failed: false,
        });
        let err = block_on(chunk_region(
            &client,
            None,
            &rg,
            &image,
            false,
            None,
            reader,
            0,
            Path::new("disk.ext4"),
            false,
        ))
        .unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("chunking disk.ext4"), "{err}");
        assert!(err.contains("the disk is gone"), "{err}");
        assert!(server.seen().is_empty());
    }

    /// Reads run off the upload thread. Chunk contents, order and all-zero flags
    /// match a synchronous pass over the region.
    #[test]
    fn a_streamed_region_yields_its_chunks_in_order() {
        use futures::StreamExt;
        use std::thread::ThreadId;
        type Readers = Arc<std::sync::Mutex<std::collections::HashSet<ThreadId>>>;
        struct Recorded(std::io::Cursor<Arc<[u8]>>, Option<Readers>);
        impl Read for Recorded {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if let Some(readers) = &self.1 {
                    readers.lock().unwrap().insert(std::thread::current().id());
                }
                self.0.read(buf)
            }
        }
        let mut data = pseudo_random(6 << 20, 1);
        data.resize(data.len() + (36 << 20), 0);
        data.extend(pseudo_random(3 << 20, 2));
        let data: Arc<[u8]> = data.into();
        let chunker = |readers: Option<Readers>| -> RegionChunker {
            let reader: Box<dyn Read + Send> =
                Box::new(Recorded(std::io::Cursor::new(data.clone()), readers));
            fastcdc::v2020::StreamCDC::new(
                std::io::BufReader::new(reader),
                CDC_MIN,
                CDC_AVG,
                CDC_MAX,
            )
        };
        let expected: Vec<(u64, usize, bool)> = chunker(None)
            .map(|c| {
                let c = c.unwrap();
                (c.offset, c.length, c.data.iter().all(|&b| b == 0))
            })
            .collect();
        assert!(expected.iter().any(|c| c.2), "no all-zero chunk");
        assert!(expected.iter().filter(|c| !c.2).count() > 1);
        let readers = Readers::default();
        let chunks = chunks_on_blocking_pool(chunker(Some(readers.clone())));
        let (streamed, driver): (Vec<(u64, usize, bool)>, ThreadId) = block_on(async {
            let streamed = chunks
                .map(|c| {
                    let (zero, c) = c.unwrap();
                    assert_eq!(c.data, data[c.offset as usize..][..c.length]);
                    (c.offset, c.length, zero)
                })
                .collect()
                .await;
            (streamed, std::thread::current().id())
        });
        assert_eq!(streamed, expected);
        let readers = readers.lock().unwrap();
        assert!(!readers.is_empty());
        assert!(!readers.contains(&driver), "read on the upload thread");
    }

    /// The stream yields earlier chunks, reports the first read error once, then ends.
    #[test]
    fn a_streamed_region_ends_at_its_first_read_error() {
        use futures::StreamExt;
        // The chunker fills a CDC_MAX buffer before it cuts: one whole chunk, then the error.
        let reader: Box<dyn Read + Send> = Box::new(FailsAfter {
            left: CDC_MAX + CDC_MAX / 2,
            failed: false,
        });
        let chunker = fastcdc::v2020::StreamCDC::new(
            std::io::BufReader::new(reader),
            CDC_MIN,
            CDC_AVG,
            CDC_MAX,
        );
        let items: Vec<_> = block_on(chunks_on_blocking_pool(chunker).collect());
        let (last, before) = items.split_last().unwrap();
        assert!(matches!(before, [Ok((true, _))]));
        let err = format!("{:#}", last.as_ref().unwrap_err());
        assert!(err.contains("the disk is gone"), "{err}");
    }

    /// Reject a complete blob with a digest mismatch without retrying.
    #[test]
    fn a_blob_digest_mismatch_is_final() {
        install_crypto();
        let server = FakeServer::start(vec![FakeServer::reply(200, "corrupt")]);
        let rg = fake_registry(&server);
        let (client, _auth) = client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let layer = chunk_descriptor(CHUNK_MEDIA_TYPE, &sha256_hex(b"correct"), 7, 0, 7);
        let err = block_on(pull_blob_bytes(&client, &image, &layer, MAX_CHUNK_BLOB)).unwrap_err();
        assert!(!err.retried(), "{err:#}");
        assert!(format!("{err:#}").contains("digest"), "{err:#}");
        assert_eq!(server.seen().len(), 1);
    }

    /// After an unanswered transparent-zstd PUT, POST a new session and PUT the same
    /// frame to its new `Location`.
    #[test]
    fn a_transparent_upload_retry_starts_a_new_session() {
        install_crypto();
        let server = FakeServer::start(vec![
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            "HTTP/1.1 202 Accepted\r\nLocation: /upload/first\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            String::new(),
            "HTTP/1.1 202 Accepted\r\nLocation: /upload/second\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        let rg = fake_registry(&server);
        let (client, _auth) = client(&rg).unwrap();
        let http = http_client(&rg).unwrap();
        let image = make_ref(&rg, "repo", "tag").unwrap();
        let raw = b"chunk".to_vec();
        let frame = zstd_with_size(&raw).unwrap();
        let (desc, uploaded) = block_on(put_raw_chunk(
            &client,
            Some(&http),
            &rg,
            &image,
            true,
            None,
            raw,
            0,
            5,
            false,
        ))
        .unwrap();
        assert!(uploaded);
        assert_eq!(desc.digest, format!("sha256:{}", sha256_hex_raw(b"chunk")));
        let seen = server.seen();
        assert_eq!(
            seen.iter().map(|r| r.method.as_str()).collect::<Vec<_>>(),
            ["HEAD", "POST", "PUT", "POST", "PUT"]
        );
        assert_eq!(seen[2].path, "/upload/first");
        assert_eq!(seen[4].path, "/upload/second");
        assert_eq!(seen[2].body, frame);
        assert_eq!(seen[4].body, frame);
        assert_eq!(seen[2].query, seen[4].query);
    }

    /// Mix patterned bytes with pseudorandom data for partial compression.
    fn compressible(len: usize, seed: u64) -> Vec<u8> {
        let mut raw = pseudo_random(len, seed);
        for (i, b) in raw.iter_mut().enumerate() {
            if i % 7 >= 4 {
                *b = (i % 13) as u8;
            }
        }
        raw
    }

    /// After a sized write, the upload still sends the chunk frame and names it by its digest.
    #[test]
    fn a_compressed_chunk_is_its_chunk_frame_after_a_sized_write() {
        install_crypto();
        for (len, seed) in [(300_000, 1), (7, 2), (1 << 20, 3)] {
            let server = FakeServer::start(vec![
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                "HTTP/1.1 202 Accepted\r\nLocation: /upload/one\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                "HTTP/1.1 202 Accepted\r\nLocation: /upload/two\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                "HTTP/1.1 201 Created\r\nLocation: /done\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            ]);
            let rg = fake_registry(&server);
            let (client, _auth) = client(&rg).unwrap();
            let image = make_ref(&rg, "repo", "tag").unwrap();
            let raw = compressible(len, seed);
            let frame = zstd_chunk_frame(&raw).unwrap();
            zstd_with_size(&raw).unwrap();
            let (desc, uploaded) = block_on(put_raw_chunk(
                &client, None, &rg, &image, false, None, raw, 0, len as u64, false,
            ))
            .unwrap();
            assert!(uploaded);
            assert_eq!(desc.digest, sha256_hex(&frame), "{len} bytes");
            assert_eq!(desc.size, frame.len() as i64);
            let seen = server.seen();
            assert_eq!(
                seen.iter().map(|r| r.method.as_str()).collect::<Vec<_>>(),
                ["HEAD", "POST", "PATCH", "PUT"]
            );
            assert_eq!(seen[2].body, frame, "{len} bytes");
        }
    }

    /// Workers sharing decoder contexts and buffers must recover after truncated, corrupt, or
    /// overlong frames.
    #[test]
    fn chunk_decoding_recovers_on_shared_contexts() {
        let desc = |len| chunk_descriptor(CHUNK_MEDIA_TYPE, "sha256:x", 1, 0, len);
        let pool = &Arc::new(ChunkPool::default());
        std::thread::scope(|s| {
            for t in 0..4u64 {
                s.spawn(move || {
                    for (i, len) in [1, 70_000, CDC_MAX, 300, 3 << 20].into_iter().enumerate() {
                        let raw = compressible(len, t * 16 + i as u64);
                        let frame = zstd_chunk_frame(&raw).unwrap();
                        let total = CDC_MAX as u64;
                        let decode = |frame: &[u8], len: usize| {
                            pool.place(&desc(len as u64), frame, true, total, |at, raw| {
                                Ok((at, raw.to_vec()))
                            })
                            .ok()
                        };
                        assert_eq!(decode(&frame, len), Some((0, raw.clone())));
                        if len > 300 {
                            assert_eq!(decode(&frame[..frame.len() / 2], len), None);
                            assert_eq!(decode(&frame, len - 1), None, "over its claim");
                            let mut corrupt = frame.clone();
                            let mid = corrupt.len() / 2;
                            corrupt[mid..mid + 64].fill(0xff);
                            // Corruption can yield different bytes of the expected length.
                            assert_ne!(decode(&corrupt, len), Some((0, raw.clone())));
                        }
                        assert_eq!(decode(b"not a zstd frame", len), None);
                        assert_eq!(decode(&frame, len), Some((0, raw)));
                    }
                });
            }
        });
        assert!(pool.idle_capacities(chunks::Class::Decoded).len() <= 4);
    }

    /// Retry a disconnected transparent-zstd probe before reporting lack of support.
    #[test]
    fn the_transparent_probe_recovers_after_a_disconnect() {
        install_crypto();
        let server = FakeServer::start(vec![
            String::new(),
            format!(
                "HTTP/1.1 200 OK\r\n{TRANSPARENT_ZSTD_HEADER}: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ]);
        let rg = fake_registry(&server);
        let image = make_ref(&rg, "repo", "tag").unwrap();
        assert!(block_on(detect_transparent_zstd(&rg, &image)));
        assert_eq!(server.seen().len(), 2);
    }

    fn server_error(code: u16, body: &str) -> anyhow::Error {
        anyhow::Error::from(OciDistributionError::ServerError {
            url: "http://registry.invalid/v2/team-a/app/manifests/v1".to_string(),
            code,
            message: body.to_string(),
        })
        .context("pushing the bundle manifest to team-a/app:v1")
    }

    /// The registry refuses a manifest naming content it does not hold, which is how a push
    /// learns that a `blob_exists` probe told it something untrue. `oci_client` hands that
    /// back as a `ServerError` carrying the raw body, wrapped in whatever context the push
    /// added, so recognising it means digging the OCI envelope out of the chain.
    #[test]
    fn a_refused_manifest_is_recognised_through_the_error_chain() {
        let envelope = r#"{"errors":[{"code":"MANIFEST_BLOB_UNKNOWN","message":"sha256:abc"}]}"#;
        assert!(is_manifest_blob_unknown(&server_error(400, envelope)));
        // a registry that picks a different client-error status still gets the retry
        assert!(is_manifest_blob_unknown(&server_error(404, envelope)));
        // and the shape `oci_client`'s other 4xx path produces, where the body is already
        // parsed for us
        assert!(is_manifest_blob_unknown(&anyhow::Error::from(
            OciDistributionError::RegistryError {
                envelope: serde_json::from_str::<OciEnvelope>(envelope).unwrap(),
                url: "http://registry/v2/app/manifests/v1".to_string(),
            }
        )));

        // and nothing else does
        let other = r#"{"errors":[{"code":"MANIFEST_INVALID","message":"nope"}]}"#;
        assert!(!is_manifest_blob_unknown(&server_error(400, other)));
        assert!(!is_manifest_blob_unknown(&server_error(500, envelope)));
        assert!(!is_manifest_blob_unknown(&server_error(
            400,
            "<html>502</html>"
        )));
        assert!(!is_manifest_blob_unknown(&anyhow::anyhow!(
            "connection reset"
        )));
    }

    /// On that refusal the push runs again with dedup off, and only then — a push that fails
    /// for any other reason must not silently re-upload the whole image.
    #[test]
    fn a_refused_manifest_re_pushes_once_without_dedup() {
        let envelope = r#"{"errors":[{"code":"MANIFEST_BLOB_UNKNOWN","message":"sha256:abc"}]}"#;

        let seen = std::sync::Mutex::new(Vec::new());
        let out = crate::blockrt::block_on(with_upload_retry("push", |force| {
            seen.lock().unwrap().push(force);
            async move {
                if force {
                    Ok("pushed")
                } else {
                    Err(server_error(400, envelope))
                }
            }
        }))
        .unwrap();
        assert_eq!(out, "pushed");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![false, true],
            "one retry, dedup off"
        );

        // an unrelated failure is returned as-is, with no second attempt
        let seen = std::sync::Mutex::new(Vec::new());
        let err = crate::blockrt::block_on(with_upload_retry("push", |force| {
            seen.lock().unwrap().push(force);
            async move { Err::<&str, _>(anyhow::anyhow!("connection reset")) }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("connection reset"));
        assert_eq!(*seen.lock().unwrap(), vec![false], "no retry");
    }

    /// A missing blob triggers a full retry only for a complete snapshot. A partial push
    /// reports why it cannot retry.
    #[test]
    fn a_partial_diff_push_does_not_re_push_a_refused_manifest() {
        let envelope = r#"{"errors":[{"code":"MANIFEST_BLOB_UNKNOWN","message":"sha256:abc"}]}"#;
        let seen = std::sync::Mutex::new(Vec::new());
        let err = crate::blockrt::block_on(diff_push_retry(true, |force| {
            seen.lock().unwrap().push(force);
            async move { Err::<&str, _>(server_error(400, envelope)) }
        }))
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot be re-pushed without dedup"),
            "{err:#}"
        );
        assert_eq!(*seen.lock().unwrap(), vec![false], "no re-push");

        let seen = std::sync::Mutex::new(Vec::new());
        let out = crate::blockrt::block_on(diff_push_retry(false, |force| {
            seen.lock().unwrap().push(force);
            async move {
                if force {
                    Ok("pushed")
                } else {
                    Err(server_error(400, envelope))
                }
            }
        }))
        .unwrap();
        assert_eq!(out, "pushed");
        assert_eq!(*seen.lock().unwrap(), vec![false, true]);
    }

    fn retry_tmpdir(tag: &str) -> std::path::PathBuf {
        let p = crate::testtmp::root().join(format!(
            "vk-push-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// `exists_many` against a real `vk-registry` answers the whole batch from its
    /// `POST /vk/manifests/exists` endpoint — held tags true, the rest false, in order — and
    /// short-circuits an empty batch without a request.
    #[test]
    fn exists_many_batches_against_a_real_registry() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("exists-batch");
        let store = vk_registry::Store::new(dir.join("store")).unwrap();
        let blob = store.put_blob(&[7u8; 64]).unwrap();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{blob}","size":64}},"layers":[]}}"#
        );
        for tag in ["snap-a", "snap-c"] {
            store
                .put_manifest(
                    "build-cache",
                    tag,
                    "application/vnd.oci.image.manifest.v1+json",
                    manifest.as_bytes(),
                )
                .unwrap();
        }
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: std::sync::Arc::new(store),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        assert_eq!(
            exists_many(&rg, "build-cache", &["snap-a", "snap-b", "snap-c"]),
            vec![true, false, true],
        );
        // The endpoint answered, so the HEAD fallback was not taken: this registry is not
        // remembered as lacking it (a 404/405 would have recorded it here).
        let base = lock_base(&rg).unwrap();
        assert!(
            !NO_EXISTS_BATCH.lock().unwrap().contains(&base),
            "the batch endpoint should have answered, not fallen back to HEADs"
        );
        // an empty batch is answered without a request.
        assert_eq!(exists_many(&rg, "build-cache", &[]), Vec::<bool>::new());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A raw file put over HTTP: streamed up once in several chunks, tagged in two
    /// repositories (the second mounting the first's blob), read back whole from either, and
    /// stored as the raw file the registry serves at `/files/`, with its retention.
    #[test]
    fn a_raw_file_round_trips_through_a_real_registry() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("raw-file");
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: std::sync::Arc::clone(&store),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        // Over the client's 4 MiB PATCH size, so the upload takes several.
        let bytes: Vec<u8> = (0..9u32 << 20).map(|i| (i % 253) as u8).collect();
        let src = dir.join("medium.iso");
        std::fs::write(&src, &bytes).unwrap();
        let (sha256, size) = hash_file(&src).unwrap();
        let keep = BTreeMap::from([(
            vk_registry::RETENTION_ANNOTATION.to_string(),
            vk_registry::RETENTION_KEEP.to_string(),
        )]);
        let tags = [
            ("files/sha256", sha256.as_str()),
            ("files/iso", "medium.iso"),
        ];
        put_raw_file(&rg, &tags, &src, &sha256, size, Some("medium.iso"), &keep).unwrap();
        for (name, tag) in tags {
            let out = dir.join(format!("out-{}", name.replace('/', "-")));
            let file = raw_file(&rg, name, tag).unwrap().unwrap();
            pull_raw_file(&rg, name, tag, &file, &out, false).unwrap();
            // Without `replace`, what is there stays.
            assert!(pull_raw_file(&rg, name, tag, &file, &out, false).is_err());
            pull_raw_file(&rg, name, tag, &file, &out, true).unwrap();
            assert_eq!(file.sha256, sha256);
            assert_eq!(file.size, bytes.len() as u64);
            assert_eq!(file.title.as_deref(), Some("medium.iso"));
            assert_eq!(std::fs::read(&out).unwrap(), bytes);
            let (_, manifest, _) = store.get_manifest(name, tag).unwrap().unwrap();
            assert_eq!(
                vk_registry::raw_file_layer(&manifest),
                Some((sha256.clone(), bytes.len() as u64))
            );
            assert_eq!(
                vk_registry::Retention::of_manifest(&manifest),
                vk_registry::Retention::Keep
            );
        }
        assert!(raw_file(&rg, "files/iso", "absent").unwrap().is_none());
        // A file that does not hash to the digest it is put as is refused, and no tag names it.
        let other = "0".repeat(64);
        let tags = [("files/sha256", other.as_str())];
        assert!(put_raw_file(&rg, &tags, &src, &other, size, None, &keep).is_err());
        assert!(raw_file(&rg, "files/sha256", &other).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bundle is absent only when the registry says so; any other answer is an error that
    /// keeps its cause.
    #[test]
    fn a_refused_bundle_lookup_is_not_an_absent_bundle() {
        let dir = retry_tmpdir("refused-lookup");
        std::fs::create_dir_all(&dir).unwrap();
        let view = dir.join("img.vk_ro_img");
        let digest = format!("sha256:{}", "0".repeat(64));
        for by in ["t", digest.as_str()] {
            let refused = |status| {
                let (authority, _) = serve_manifest_status(status);
                Registry::for_share(authority, true, None, String::new(), None, None, None)
            };
            let fetched = |status| fetch_bundle(&refused(status), "img", by).map(|b| b.is_some());
            let pulled = |status| {
                try_pull_ext4_lazy(&refused(status), "img", by, &view, "img", None, None)
                    .map(|v| v.is_some())
            };
            for answered in [&fetched as &dyn Fn(u16) -> Result<bool>, &pulled] {
                assert!(!answered(404).unwrap(), "{by}");
                let e = format!("{:#}", answered(500).unwrap_err());
                assert!(e.contains("resolving ") && e.contains("500"), "{by}: {e}");
                let e = format!("{:#}", answered(401).unwrap_err());
                assert!(e.contains("Not authorized"), "{by}: {e}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Only the registry saying it has no such manifest reads as an absent file: an
    /// unauthorized pull or a server failure is an error.
    #[test]
    fn only_a_missing_manifest_reads_as_absent() {
        let envelope = |code| OciDistributionError::RegistryError {
            envelope: OciEnvelope {
                errors: vec![oci_client::errors::OciError {
                    code,
                    message: String::new(),
                    detail: serde_json::Value::Null,
                }],
            },
            url: String::new(),
        };
        let server = |code| OciDistributionError::ServerError {
            code,
            url: String::new(),
            message: String::new(),
        };
        assert!(is_manifest_unknown(&envelope(
            OciErrorCode::ManifestUnknown
        )));
        assert!(is_manifest_unknown(&envelope(OciErrorCode::NameUnknown)));
        assert!(is_manifest_unknown(&envelope(OciErrorCode::NotFound)));
        assert!(is_manifest_unknown(&server(404)));
        assert!(!is_manifest_unknown(&envelope(OciErrorCode::Denied)));
        assert!(!is_manifest_unknown(&server(500)));
        assert!(!is_manifest_unknown(
            &OciDistributionError::UnauthorizedError { url: String::new() }
        ));
    }

    /// The forced push the retry re-runs, end to end against a real `vk-registry`: every
    /// blob a bundle is made of — ext4 chunks, config, kernel, initrd — is uploaded and the
    /// manifest is accepted, with the kernel blob deleted behind the client's back first so
    /// the push has to put it back.
    ///
    /// This is a smoke test of the forced path, not a discriminator for any one dedup site:
    /// a blob `HEAD` against this registry is answered locally and truthfully, so an
    /// ordinary push recovers from a deleted blob too. What makes `force` load-bearing is
    /// the diff push's parent-layer reuse, which takes no probe at all — covered by the
    /// `with_upload_retry` tests above for control flow, and by this one for the property
    /// that a forced push of a whole bundle leaves the store complete.
    #[test]
    fn a_forced_push_uploads_every_blob_a_bundle_is_made_of() {
        // reqwest here is built on `rustls-no-provider`, so a provider has to be installed
        // before any client is
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("push-retry");
        let store_root = dir.join("store");
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        // an ext4 image, plus the two raw blobs `push_file` handles
        std::fs::write(bundle.join("boot.kind"), "generic-disk").unwrap();
        std::fs::write(bundle.join("runner.ext4"), vec![3u8; 200_000]).unwrap();
        std::fs::write(bundle.join("vmlinuz"), b"kernel bytes").unwrap();
        std::fs::write(bundle.join("initrd.img"), b"initrd bytes").unwrap();

        let store = vk_registry::Store::new(store_root.clone()).unwrap();
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: std::sync::Arc::new(store),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        // plain HTTP on loopback, which `for_share`'s `insecure` flag is for. The directory
        // push is the path that reaches `push_file`, and it goes through a `Config`.
        let cfg = crate::config::Config {
            registry: Some(Registry::for_share(
                url,
                true,
                None,
                String::new(),
                None,
                None,
                None,
            )),
            ..Default::default()
        };

        let rg = cfg.registry.as_ref().unwrap();
        push(&cfg, &bundle, "app:v1").expect("the first push succeeds");

        // Delete the kernel blob, leaving everything the client remembers intact — the
        // shape a `gc` between two pushes produces. Without `force` reaching `push_file`
        // the retry would skip it again and be refused a second time.
        // `sha256_hex` returns the `sha256:`-prefixed digest; the store names files by the
        // bare hex.
        let bare = |digest: &str| digest.trim_start_matches("sha256:").to_string();
        let kernel_hex = bare(&sha256_hex(b"kernel bytes"));
        for sub in ["blobs/sha256", "blobs/zstd"] {
            let _ = std::fs::remove_file(stored_blob(&store_root, sub, &kernel_hex));
        }

        let present = |hex: &str| {
            stored_blob(&store_root, "blobs/sha256", hex).is_file()
                || stored_blob(&store_root, "blobs/zstd", hex).is_file()
        };
        assert!(!present(&kernel_hex), "the fixture deleted it");

        crate::blockrt::block_on(push_async(rg, &bundle, "app", "v2", true))
            .expect("a forced push succeeds");
        assert!(
            present(&kernel_hex),
            "a forced push must re-upload the kernel"
        );
        assert!(
            present(&bare(&sha256_hex(b"initrd bytes"))),
            "and the initrd, by the same route"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_without_registry_section_errs() {
        // The existence-check CLI fails clearly (before any network) when the
        // host config carries no [registry] section.
        let cfg = crate::config::Config::default();
        let err = inspect(&cfg, "appbuilder:latest").unwrap_err();
        assert!(
            err.to_string().contains("[registry]"),
            "expected a missing-[registry] error, got: {err}"
        );
    }

    #[test]
    fn staging_bundles_of_one_scratch_dir_never_collide() {
        // The stages of a build pull and push through one cache repo, into one scratch dir:
        // what keeps their staging bundles apart is the artifact each is assembling. Two
        // stages sharing a bundle serialize their pulls and clobber each other's pushes.
        let scratch = Path::new("/tmp/vk-build-42-0");
        let go = staging_bundle(&scratch.join("go-compiler.ext4"), ".vkpull-");
        let rust = staging_bundle(&scratch.join("rust-compiler.ext4"), ".vkpull-");
        assert_eq!(go, scratch.join(".vkpull-go-compiler"));
        assert_ne!(go, rust);
        // The pull and the push of one stage are distinct too (a push stages beside the
        // very ext4 a pull would place there).
        assert_ne!(
            go,
            staging_bundle(&scratch.join("go-compiler.ext4"), ".vkpush-")
        );
        // The directory a pull assembles into has to be as distinct as the bundle it is
        // promoted onto. Two image sources from one registry differ only after a dot, and
        // the pull locks are keyed on the bundle path — so a shared assembly directory is
        // one nothing serializes, and both pulls reassemble into the same `runner.ext4`.
        let a = staging_bundle(&scratch.join("image_ghcr.io_org_a_1-0011.ext4"), ".vkpull-");
        let b = staging_bundle(&scratch.join("image_ghcr.io_org_b_1-2233.ext4"), ".vkpull-");
        assert_ne!(a, b);
        let tmp = |bundle: &Path| staging_tmp(bundle.file_name().unwrap());
        assert_ne!(tmp(&a), tmp(&b));
        // A path with no stem to take the name from still yields one ordinary component:
        // flattening removes any separator the fallback carries, and the prefix keeps the
        // name from ever *being* `.` or `..` — so no artifact path, however degenerate,
        // points the bundle outside its parent.
        for degenerate in ["/", "..", "/a/..ext4"] {
            let d = staging_bundle(Path::new(degenerate), ".vkpull-");
            let name = d.file_name().expect("a staging bundle always names a dir");
            let bytes = name.as_encoded_bytes();
            assert!(
                bytes.starts_with(b".vkpull-"),
                "{degenerate} kept the prefix"
            );
            assert!(
                !bytes.contains(&b'/'),
                "{degenerate} stayed a single component: {name:?}"
            );
        }
    }

    #[test]
    fn chunkmap_round_trip_and_sharding() {
        let dir = crate::testtmp::root().join(format!("virtkit-chunkmap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hex = format!("ab{}", "c".repeat(62)); // 64 hex chars
        assert_eq!(chunkmap_get(&dir, &hex), None); // miss before any write
        let blob = format!("sha256:{}", "d".repeat(64));
        chunkmap_put(&dir, &hex, &blob, 1234);
        assert_eq!(chunkmap_get(&dir, &hex), Some((blob.clone(), 1234)));
        // A recorded digest that is not canonical is a miss, not a layer to name.
        for bad in [
            format!("sha256:{blob}"),
            "sha256:deadbeef".to_string(),
            "d".repeat(64),
        ] {
            chunkmap_put(&dir, &hex, &bad, 1234);
            assert_eq!(chunkmap_get(&dir, &hex), None, "{bad}");
        }
        // sharded by the first two hex chars (no flat pile of entries)
        assert!(dir.join("ab").join(&hex[2..]).is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_config_round_trips_run_config() {
        use vk_core::runcfg::RunConfig;
        let rc = RunConfig {
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
            user: "app".into(),
            ..Default::default()
        };
        let cfg = BundleConfig {
            total_size: 4096,
            chunk_count: 2,
            boot_kind: "generic-disk".into(),
            compression: "zstd".into(),
            has_kernel: false,
            has_initrd: false,
            run_config: Some(rc.clone()),
            meta: None,
        };
        // the config blob push writes and pull reads must preserve run_config verbatim.
        let json = serde_json::to_vec(&cfg).unwrap();
        let back: BundleConfig = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.run_config, Some(rc.clone()));

        // `login_env` belongs to a boot, not to an image.
        let mut booted: serde_json::Value = serde_json::from_slice(&json).unwrap();
        booted["run_config"]["login_env"] = "none".into();
        let back: BundleConfig = serde_json::from_value(booted).unwrap();
        assert_eq!(back.run_config, Some(rc));

        // an older bundle's config (no run_config key) still decodes, as None.
        let legacy = serde_json::json!({
            "total_size": 4096, "chunk_count": 2, "boot_kind": "generic-disk",
            "compression": "zstd", "has_kernel": false, "has_initrd": false,
        });
        let back: BundleConfig = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.run_config, None);
    }

    /// An absent run-config sidecar is a bundle with no run config; a corrupt one must
    /// fail the push rather than publish an image that silently boots without its
    /// Env/User.
    #[test]
    fn bundle_config_rejects_corrupt_sidecar() {
        let dir = crate::testtmp::root().join(format!("vk-bundle-sidecar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("boot.kind"), "generic-disk").unwrap();
        let cfg = bundle_config_from_dir(&dir, 4096, 1, false, false).unwrap();
        assert_eq!(cfg.run_config, None);
        std::fs::write(dir.join("runner.ext4.json"), b"{not json").unwrap();
        let Err(err) = bundle_config_from_dir(&dir, 4096, 1, false, false) else {
            panic!("a corrupt sidecar must fail the push");
        };
        assert!(
            err.to_string().contains("runner.ext4.json"),
            "the error must name the sidecar: {err}"
        );
        // A sidecar that exists but cannot be read (here: it is a directory) must also
        // fail the push, not degrade to an image with no run config.
        std::fs::remove_file(dir.join("runner.ext4.json")).unwrap();
        std::fs::create_dir(dir.join("runner.ext4.json")).unwrap();
        let Err(err) = bundle_config_from_dir(&dir, 4096, 1, false, false) else {
            panic!("an unreadable sidecar must fail the push");
        };
        assert!(
            err.to_string().contains("runner.ext4.json"),
            "the error must name the sidecar: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// High-entropy pseudo-random bytes (a splitmix64 stream) so the CDC gear-hash
    /// hits cut points like real ext4 content would — a low-entropy/periodic buffer
    /// can refuse to split at all.
    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut out = vec![0u8; len];
        for word in out.chunks_mut(8) {
            state = state.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^= z >> 31;
            for (i, b) in word.iter_mut().enumerate() {
                *b = (z >> (8 * i)) as u8;
            }
        }
        out
    }

    /// The chunk digests of a buffer (sha256 of each chunk's zstd-compressed bytes),
    /// the exact dedup key push/pull use.
    fn chunk_digests(buf: &[u8]) -> Vec<String> {
        // the exact streaming path push uses (StreamCDC over a reader).
        fastcdc::v2020::StreamCDC::new(std::io::Cursor::new(buf), CDC_MIN, CDC_AVG, CDC_MAX)
            .map(|c| {
                let comp = zstd_chunk_frame(&c.unwrap().data).unwrap();
                sha256_hex(&comp)
            })
            .collect()
    }

    /// A `Registry` whose repo is a path routes to the local store backend.
    fn local_registry(root: &Path) -> Registry {
        Registry::for_share(
            root.display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        )
    }

    /// The builds into one local store, in whatever process, exclude each other on a key:
    /// its lock is one of the host, shared with a lock manager made to share the store's.
    #[test]
    fn a_local_stores_build_lock_is_shared_on_the_host() {
        // In a process of its own: a child another test forks keeps a copy of a lock's
        // socket until it execs, and nothing unbinds a socket before then.
        const CHILD: &str = "VK_TEST_LOCAL_BUILD_LOCK";
        let Some(root) = vk_testchild::child_marker(CHILD).map(PathBuf::from) else {
            let root = crate::testtmp::root().join(format!(
                "virtkit-test-local-build-lock-{}",
                std::process::id()
            ));
            vk_testchild::in_child(
                "registry::tests::a_local_stores_build_lock_is_shared_on_the_host",
                CHILD,
                &root,
            );
            return;
        };
        let rg = local_registry(&root);
        let me = vk_host::jobid::job_identity();
        let poll = Duration::from_millis(10);
        let soon = Duration::from_secs(60);
        let mut waits: Vec<String> = Vec::new();

        let held = build_lock(&rg, "cache:k", &mut |h| waits.push(h.into())).expect("a free key");
        assert!(build_lock(&rg, "cache:other", &mut |h| waits.push(h.into())).is_some());
        assert!(waits.is_empty(), "nothing was waited for: {waits:?}");
        // A second build of the key waits, naming the first, and goes on without the lock.
        let brief = Duration::from_millis(100);
        assert!(build_lock_waiting(&rg, "cache:k", brief, &mut |h| waits.push(h.into())).is_none());
        assert_eq!(waits, [me.as_str()]);
        // Keep the first lock until the second build reports contention.
        let (waiting, waited) = std::sync::mpsc::channel();
        let waiter = {
            let root = root.clone();
            std::thread::spawn(move || {
                local_build_lock(&root, "cache:k", soon, poll, &mut |_| {
                    let _ = waiting.send(());
                })
                .is_some()
            })
        };
        waited
            .recv_timeout(soon)
            .expect("the second build never said it waits");
        drop(held);
        assert!(waiter.join().unwrap());

        // A silent holder still blocks the waiter and appears as “another process”.
        // vk-registry tests the answer deadline, including `hostlock::answer_by`'s grace period.
        let mute = vk_registry::lock::HostLocks::new(&root)
            .and_then(|locks| locks.addr("cache:mute"))
            .unwrap();
        let _mute = std::os::unix::net::UnixListener::bind_addr(&mute).unwrap();
        waits.clear();
        assert!(
            build_lock_waiting(&rg, "cache:mute", brief, &mut |h| waits.push(h.into())).is_none()
        );
        assert_eq!(waits, ["another process"]);

        // A manager sharing the store's locks leases the same names.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let served = vk_registry::lock::LockManager::host_shared(&root).unwrap();
        let ttl = Duration::from_secs(30);
        let acquire = |wait: Duration| {
            rt.block_on(served.acquire("cache:k", ttl, "task A", std::time::Instant::now() + wait))
        };
        let owner = acquire(soon).expect("the build is done");
        waits.clear();
        assert!(build_lock_waiting(&rg, "cache:k", brief, &mut |h| waits.push(h.into())).is_none());
        assert_eq!(waits, ["task A"]);
        assert!(served.release("cache:k", &owner));
        let held = local_build_lock(&root, "cache:k", soon, poll, &mut |_| {}).expect("released");
        assert!(acquire(Duration::ZERO).is_none(), "a build holds the key");
        assert_eq!(
            rt.block_on(served.holder_on_host("cache:k")).as_deref(),
            Some(me.as_str())
        );
        drop(held);
        assert!(acquire(soon).is_some());
    }

    #[test]
    fn retired_bundles_are_rejected_before_transferring_layers() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("retired-bundle");
        let root = dir.join("store");
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let ext4 = bundle.join("runner.ext4");
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(root.clone()).unwrap());
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        for marker in [None, Some("systemd"), Some("generic-cpio")] {
            if let Some(marker) = marker {
                std::fs::write(bundle.join("boot.kind"), marker).unwrap();
            }
            let err = local::push_bundle(&root, &bundle, "legacy", "latest").unwrap_err();
            assert!(err.to_string().contains("unsupported boot.kind"), "{err:#}");
            let err =
                block_on(push_async(&remote, &bundle, "legacy", "latest", false)).unwrap_err();
            assert!(err.to_string().contains("unsupported boot.kind"), "{err:#}");
            let stats = store.stats().unwrap();
            assert_eq!(stats.identity_bytes + stats.zstd_bytes, 0);
        }

        // Seed an old bundle through the low-level cache writer, then try a fresh pull.
        let digest = push_ext4(&local_registry(&root), "legacy", "old", &ext4, "systemd").unwrap();
        let (client, auth) = client(&remote).unwrap();
        let image = make_digest_ref(&remote, "legacy", &digest).unwrap();
        let dest = dir.join("pulled");
        let err = block_on(pull_into(
            &client,
            &auth,
            &image,
            "legacy",
            &digest,
            &held(&dest),
            "legacy",
            &Arc::default(),
            &ChunkCache::create(tier_above(&dest)).unwrap(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("unsupported boot.kind"), "{err:#}");
        assert!(!dest.exists() && !dest.with_extension("tmp").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `path` as a pull takes it: its name in the directory it is in, made if missing.
    fn held(path: &Path) -> Held {
        Arc::new(Dir::create_all(dir_of(path), 0o777).unwrap()).hold(path.file_name().unwrap())
    }

    /// Where the store at `root` keeps the blob `hex` in its pool `sub`: in its shard, unless
    /// the store is one from before shards, which has no layout file.
    fn stored_blob(root: &Path, sub: &str, hex: &str) -> PathBuf {
        match root.join(".layout").exists() {
            true => vk_registry::shard_path(&root.join(sub), hex),
            false => root.join(sub).join(hex),
        }
    }

    /// Store `body` as `<name>:<tag>` in `root`'s store the way the registry lays a manifest
    /// out, past `Store::put_manifest`'s refusals: what the relay keeps of an upstream's
    /// manifest, or a store written before them. Returns its digest.
    fn plant_manifest(root: &Path, name: &str, tag: &str, body: &[u8]) -> String {
        let digest = sha256_hex(body);
        let blob = stored_blob(root, "blobs/sha256", &digest[7..]);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(blob, body).unwrap();
        let tags = root.join("repos").join(name).join("tags");
        std::fs::create_dir_all(&tags).unwrap();
        std::fs::write(tags.join(tag), &digest).unwrap();
        digest
    }

    /// A TCP proxy to `upstream` (`host:port`) logging the request line of each HTTP/1.1
    /// request, with ` +zstd` appended when Accept-Encoding contains `zstd`. It logs the
    /// request before forwarding the final blank line, so the log is complete when the
    /// client call returns. Line-by-line forwarding supports only bodiless requests such
    /// as pull GETs and HEADs. Returns the proxy's `host:port` and the log.
    fn recording_proxy(upstream: String) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, Write};
        use std::net::Shutdown;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = log.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { return };
                let Ok(server) = std::net::TcpStream::connect(&upstream) else {
                    continue;
                };
                let (mut answers, mut to_client) =
                    (server.try_clone().unwrap(), client.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut answers, &mut to_client);
                    let _ = to_client.shutdown(Shutdown::Write);
                });
                let (recorder, mut to_server) = (recorder.clone(), server);
                std::thread::spawn(move || {
                    let mut requests = std::io::BufReader::new(client);
                    let (mut line, mut request) = (Vec::new(), None::<String>);
                    while matches!(requests.read_until(b'\n', &mut line), Ok(n) if n > 0) {
                        let text = String::from_utf8_lossy(&line);
                        let header = text.to_ascii_lowercase();
                        if text.ends_with(" HTTP/1.1\r\n") {
                            request = Some(text.trim_end().to_string());
                        } else if header.starts_with("accept-encoding:")
                            && header.contains("zstd")
                            && let Some(request) = &mut request
                        {
                            request.push_str(" +zstd");
                        } else if text == "\r\n"
                            && let Some(request) = request.take()
                        {
                            recorder.lock().unwrap().push(request);
                        }
                        if to_server.write_all(&line).is_err() {
                            break;
                        }
                        line.clear();
                    }
                    let _ = to_server.shutdown(Shutdown::Write);
                });
            }
        });
        (addr, log)
    }

    /// A bundle whose chunk is not named by its canonical digest fails every restore, eager or
    /// lazy, over HTTP or from a local store, naming the chunk, before any chunk is read and
    /// before any blob is asked of the registry. The chunk such a digest would have named sits
    /// where each restore reads chunks from — the node's shared chunk cache, the store's own
    /// blobs — beside a file one step outside them, and the same bundle naming it canonically
    /// restores from there.
    #[test]
    fn a_chunk_not_named_by_its_canonical_digest_fails_the_restore_unread() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("noncanonical-chunk");
        let root = dir.join("store");
        let store = std::sync::Arc::new(vk_registry::Store::new(root.clone()).unwrap());
        let (proxy, requests) =
            recording_proxy(serve_store(store.clone(), vk_registry::auth::Auth::None));
        let remote = Registry::for_share(proxy, true, None, String::new(), None, None, None);
        let local = local_registry(&root);

        // Another image's chunk: in the store, and in the node's shared chunk cache, which
        // every HTTP restore below stages beside (`state/registry/img/` puts it at
        // `state/registry/chunks`); and its bytes one step outside either.
        let state = dir.join("state/registry");
        let img = state.join("img");
        let secret = vec![0x5a; 4096];
        let secret_digest = store.put_blob(&secret).unwrap();
        let secret_hex = secret_digest[7..].to_string();
        let cached = chunk_codec_dir(&state.join("chunks"), VK_RO_IMG_CODEC_RAW);
        std::fs::create_dir_all(&cached).unwrap();
        std::fs::create_dir_all(&img).unwrap();
        std::fs::write(cached.join(&secret_hex), &secret).unwrap();
        std::fs::write(cached.join("../outside"), &secret).unwrap();
        std::fs::write(root.join("blobs/outside"), &secret).unwrap();
        let config = BundleConfig {
            total_size: secret.len() as u64,
            chunk_count: 1,
            boot_kind: "generic-disk".to_string(),
            compression: "zstd".to_string(),
            has_kernel: false,
            has_initrd: false,
            run_config: None,
            meta: None,
        };
        let config = serde_json::to_vec(&config).unwrap();
        let config_digest = store.put_blob(&config).unwrap();
        let bundle = |chunk: &str| {
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": OCI_IMAGE_MEDIA_TYPE,
                "config": {"mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config.len()},
                "layers": [{
                    "mediaType": CHUNK_MEDIA_TYPE_RAW,
                    "digest": chunk,
                    "size": secret.len(),
                    "annotations": {ANN_OFFSET: "0", ANN_LENGTH: secret.len().to_string()},
                }],
            });
            plant_manifest(&root, "img", "t", &serde_json::to_vec(&manifest).unwrap())
        };
        let (client, auth) = client(&remote).unwrap();
        let pulled = img.join("pulled.ext4");
        let view = img.join("view.vk_ro_img");

        for bad in [
            format!("sha256:{secret_digest}"),
            "sha256:../outside".to_string(),
        ] {
            let digest = bundle(&bad);
            requests.lock().unwrap().clear();
            let refused = |err: anyhow::Error| {
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("layer 0") && msg.contains(&format!("{bad:?}")),
                    "{msg}"
                );
            };

            let image = make_digest_ref(&remote, "img", &digest).unwrap();
            let dest = img.join(&digest[7..]);
            refused(
                block_on(pull_into(
                    &client,
                    &auth,
                    &image,
                    "img",
                    &digest,
                    &held(&dest),
                    "img",
                    &Arc::default(),
                    &ChunkCache::create(tier_above(&dest)).unwrap(),
                ))
                .unwrap_err(),
            );
            assert!(!dest.exists() && !dest.with_extension("tmp").exists());
            for rg in [&remote, &local] {
                refused(try_pull_ext4(rg, "img", "t", &pulled, "img").unwrap_err());
                assert!(!pulled.exists());
                refused(
                    try_pull_ext4_lazy(rg, "img", "t", &view, "img", None, None)
                        .err()
                        .unwrap(),
                );
                assert!(!view.exists());
                refused(fetch_bundle(rg, "img", "t").err().unwrap());
            }
            let asked = requests.lock().unwrap().clone();
            assert!(!asked.is_empty());
            assert!(!asked.iter().any(|r| r.contains("/blobs/")), "{asked:?}");
        }

        // The control: the same bundle naming the chunk canonically restores every way.
        let digest = bundle(&secret_digest);
        let image = make_digest_ref(&remote, "img", &digest).unwrap();
        let dest = img.join(&digest[7..]);
        block_on(pull_into(
            &client,
            &auth,
            &image,
            "img",
            &digest,
            &held(&dest),
            "img",
            &Arc::default(),
            &ChunkCache::create(tier_above(&dest)).unwrap(),
        ))
        .unwrap();
        assert_eq!(std::fs::read(dest.join("runner.ext4")).unwrap(), secret);
        for rg in [&remote, &local] {
            assert_eq!(
                try_pull_ext4(rg, "img", "t", &pulled, "img").unwrap(),
                Some(digest.clone())
            );
            assert_eq!(std::fs::read(&pulled).unwrap(), secret);
            let lazy = try_pull_ext4_lazy(rg, "img", "t", &view, "img", None, None)
                .unwrap()
                .expect("tag present");
            assert_eq!(lazy.digest, digest);
            assert!(view.is_file());
            let fetched = fetch_bundle(rg, "img", "t").unwrap().expect("tag present");
            assert_eq!(fetched.chunks[0].digest, secret_digest);
            std::fs::remove_file(&pulled).unwrap();
            std::fs::remove_file(&view).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A restore from a local store, lazy or in full, dates each chunk as used, for the store's
    /// gc, as does the push of a diff that keeps it; and a lazy one tells a chunk it cannot look
    /// for from one that is not there.
    #[test]
    fn a_local_restore_dates_its_chunks_and_reports_a_failed_look() {
        let dir = retry_tmpdir("local-look");
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("store");
        let rg = local_registry(&root);
        let (ext4, view) = (dir.join("img.ext4"), dir.join("img.vk_ro_img"));
        std::fs::write(&ext4, compressible(2 << 16, 5)).unwrap();
        push_ext4(&rg, "img", "t", &ext4, "generic-disk").unwrap();
        let (chunks, total) = fetch_chunks(&rg, "img", "t").unwrap().unwrap();
        let digest = &chunks[0].digest;
        let pull = || try_pull_ext4_lazy(&rg, "img", "t", &view, "img", None, None);

        let blob = ["blobs/zstd", "blobs/sha256"]
            .map(|form| stored_blob(&root, form, &digest[7..]))
            .into_iter()
            .find(|blob| blob.is_file())
            .unwrap();
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &ext4).unwrap();
        let full = || {
            let out = dir.join("out.ext4");
            try_pull_ext4(&rg, "img", "t", &out, "img")
                .unwrap()
                .unwrap();
        };
        let diff = || {
            let none = ChunkDirs::default();
            let kind = "generic-disk";
            push_ext4_diff(
                &rg,
                "img",
                "diff",
                &overlay,
                &none,
                kind,
                total,
                &[],
                &[],
                &chunks,
            )
            .unwrap();
        };
        let uses: [(&str, &dyn Fn()); 3] = [
            ("lazy", &|| drop(pull().unwrap().unwrap())),
            ("full", &full),
            ("diff", &diff),
        ];
        for (what, used) in uses {
            std::fs::File::open(&blob)
                .and_then(|f| f.set_modified(old))
                .unwrap();
            used();
            assert!(blob.metadata().unwrap().modified().unwrap() > old, "{what}");
        }

        let shard = blob.parent().unwrap();
        std::fs::remove_dir_all(shard).unwrap();
        let missing = format!("{:#}", pull().err().unwrap());
        assert!(missing.contains("missing from"), "{missing}");
        // No directory to look in.
        std::fs::write(shard, b"").unwrap();
        let failed = format!("{:#}", pull().err().unwrap());
        assert!(failed.contains("looking at"), "{failed}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A local restore of a chunk named by its frame's digest, as a push to a registry on that
    /// store leaves it, decodes the frame, whether the store kept it as it was or compressed it
    /// again. A lazy restore leaves it to that one, and a view that has to be read in place is
    /// refused.
    #[test]
    fn a_local_restore_decodes_a_chunk_named_by_its_frame() {
        for again in [false, true] {
            local_restore_of_a_frame(again);
        }
    }

    fn local_restore_of_a_frame(again: bool) {
        let dir = retry_tmpdir("local-frame");
        let root = dir.join("store");
        let store = vk_registry::Store::new(root.clone()).unwrap();
        let raw = compressible(70_000, 11);
        let frame = zstd_chunk_frame(&raw).unwrap();
        let frame_digest = sha256_hex(&frame);
        if again {
            let blob = stored_blob(&root, "blobs/zstd", &frame_digest[7..]);
            std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
            std::fs::write(blob, zstd_with_size(&frame).unwrap()).unwrap();
        } else {
            assert_eq!(store.put_blob(&frame).unwrap(), frame_digest);
            assert_eq!(store.blob_codec(&frame_digest[7..]).unwrap(), Some(false));
        }
        let config = serde_json::to_vec(&BundleConfig {
            total_size: raw.len() as u64,
            chunk_count: 1,
            boot_kind: "generic-disk".to_string(),
            compression: "zstd".to_string(),
            has_kernel: false,
            has_initrd: false,
            run_config: None,
            meta: None,
        })
        .unwrap();
        let config_digest = store.put_blob(&config).unwrap();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {"mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config.len()},
            "layers": [{
                "mediaType": CHUNK_MEDIA_TYPE,
                "digest": frame_digest,
                "size": frame.len(),
                "annotations": {ANN_OFFSET: "0", ANN_LENGTH: raw.len().to_string()},
            }],
        });
        plant_manifest(&root, "img", "t", &serde_json::to_vec(&manifest).unwrap());
        let rg = local_registry(&root);
        let (view, lease) = (dir.join("img.vk_ro_img"), BuildLease::default());
        let lazy = try_pull_ext4_lazy(&rg, "img", "t", &view, "img", None, Some(&lease))
            .unwrap()
            .unwrap();
        assert!(!lazy.protected && !view.exists());
        let held = Arc::new(Dir::open(&dir).unwrap());
        let cache = ChunkCache::create(&dir.join("chunks")).unwrap();
        let dest = held.hold("held.vk_ro_img".as_ref());
        let Err(err) = try_pull_ext4_lazy_into(&rg, "img", "t", &dest, "img", &cache) else {
            panic!("a view of frames read in place");
        };
        assert!(format!("{err:#}").contains("compressed chunks"), "{err:#}");
        // From the store it was found in, with another one at its path since.
        let out = dir.join("out.raw");
        std::fs::rename(&root, dir.join("away")).unwrap();
        lazy.restore("img", &out).unwrap().expect("still in it");
        assert!(std::fs::read(&out).unwrap() == raw);
        assert!(!root.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A bundle found on a read-only mount is used from there: under its lock file if it has
    /// one, and unlocked if not. On a mount that can be written, it has to be locked.
    #[test]
    fn a_bundle_is_found_on_a_read_only_mount() {
        use std::os::unix::fs::PermissionsExt;
        const NAME: &str = "registry::tests::a_bundle_is_found_on_a_read_only_mount";
        const CHILD: &str = "VK_TEST_READ_ONLY_BUNDLE";
        let hex = "5".repeat(64);
        let Some(dir) = vk_testchild::child_marker(CHILD).map(PathBuf::from) else {
            let dir = crate::testtmp::Scratch::dir("vk-read-only-bundle");
            let (state, ro) = (dir.join("state"), dir.join("ro"));
            let bundle = state.join("registry/img").join(&hex);
            std::fs::create_dir_all(&bundle).unwrap();
            std::fs::create_dir(&ro).unwrap();
            std::fs::write(bundle.join("runner.ext4"), b"x").unwrap();
            std::fs::write(bundle.join("boot.kind"), b"generic-disk\n").unwrap();
            let _guard = vk_testchild::env_guard();
            let mut child = vk_testchild::child_test(NAME);
            bind_read_only(child.env(CHILD, &*dir), &state, &ro);
            match child.output() {
                // Neither root, nor let to make a user namespace.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                output => vk_testchild::ran_alone(NAME, &output.unwrap()),
            }
            return;
        };
        let _ = vk_tls::install_default();
        let (state, ro) = (dir.join("state"), dir.join("ro"));
        let bundle = Path::new("registry/img").join(&hex);
        // Never reached.
        let url = "http://127.0.0.1:1".to_string();
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        let resolve = |state: &Path| {
            let reference = Reference::Digest(format!("sha256:{hex}"));
            block_on(resolve_async(
                &Config::default(),
                state,
                &rg,
                "img",
                reference,
            ))
        };
        let sweep = || image::gc_idle(&state.join("registry"), Duration::ZERO);

        assert_eq!(resolve(&ro).unwrap().1, ro.join(&bundle));
        let mut local = Config::default();
        local.local.dir = Some(ro.join("registry/img"));
        image::resolve_ref(&local, &ro, &format!("local/{hex}")).unwrap();
        assert!(!state.join(&bundle).join(".inuse").exists());
        let mode = |mode| {
            let at = state.join(&bundle);
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o500);
        if std::fs::File::create(state.join(&bundle).join("new")).is_err() {
            assert!(resolve(&state).is_err());
        }
        mode(0o700);

        image::mark_used(&state.join(&bundle));
        let found = resolve(&ro).unwrap();
        sweep();
        assert!(state.join(&bundle).exists(), "evicted while resolved");
        drop(found);
        sweep();
        assert!(!state.join(&bundle).exists());
    }

    /// Have `cmd` see `from` at `to` as well, on a read-only mount of its own.
    fn bind_read_only(cmd: &mut std::process::Command, from: &Path, to: &Path) {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        let path = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        let (from, to) = (path(from), path(to));
        // SAFETY: plain system calls on memory allocated before the fork.
        unsafe {
            cmd.pre_exec(move || {
                let done = |ret| match ret {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                };
                let mount = |from: *const libc::c_char, to: *const libc::c_char, flags| {
                    done(libc::mount(
                        from,
                        to,
                        std::ptr::null(),
                        flags,
                        std::ptr::null(),
                    ))
                };
                done(libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS))?;
                mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    libc::MS_REC | libc::MS_PRIVATE,
                )?;
                mount(from.as_ptr(), to.as_ptr(), libc::MS_BIND)?;
                // The flags of the mount it is from may not be dropped.
                let mut st = std::mem::zeroed::<libc::statvfs>();
                done(libc::statvfs(to.as_ptr(), &raw mut st))?;
                let kept = st.f_flag & (libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC);
                let flags = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY;
                mount(std::ptr::null(), to.as_ptr(), flags | kept)
            });
        }
    }

    /// An image with chunks that overlap is refused by every restore, lazy or in full, from a
    /// registry or a local store, before anything is written of it.
    #[test]
    fn an_image_of_chunks_that_overlap_is_refused_every_way() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("overlap");
        let root = dir.join("store");
        let store = std::sync::Arc::new(vk_registry::Store::new(root.clone()).unwrap());
        let url = serve_store(store.clone(), vk_registry::auth::Auth::None);
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        let config = serde_json::to_vec(&BundleConfig {
            total_size: 1 << 20,
            chunk_count: 2,
            boot_kind: "generic-disk".to_string(),
            compression: "zstd".to_string(),
            has_kernel: false,
            has_initrd: false,
            run_config: None,
            meta: None,
        })
        .unwrap();
        let config_digest = store.put_blob(&config).unwrap();
        let state = dir.join("state/registry/img");
        std::fs::create_dir_all(&state).unwrap();
        for media in [CHUNK_MEDIA_TYPE_RAW, CHUNK_MEDIA_TYPE] {
            // The second starts on the first's last byte.
            let layers = [(1u64, 0u64), (2, 69_999)].map(|(seed, offset)| {
                let raw = compressible(70_000, seed);
                let blob = match media {
                    CHUNK_MEDIA_TYPE => zstd_chunk_frame(&raw).unwrap(),
                    _ => raw,
                };
                let digest = store.put_blob(&blob).unwrap();
                chunk_descriptor(media, &digest, blob.len() as i64, offset, 70_000)
            });
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": OCI_IMAGE_MEDIA_TYPE,
                "config": {"mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config.len()},
                "layers": layers,
            });
            plant_manifest(&root, "img", "t", &serde_json::to_vec(&manifest).unwrap());
            for (where_, rg) in [("local", &local_registry(&root)), ("remote", &remote)] {
                let (view, out) = (state.join("img.vk_ro_img"), state.join("img.ext4"));
                let lazy = try_pull_ext4_lazy(rg, "img", "t", &view, "img", None, None).err();
                let full = try_pull_ext4(rg, "img", "t", &out, "img").err();
                for (how, err) in [("lazy", lazy), ("full", full)] {
                    let err = format!("{:#}", err.expect(how));
                    assert!(err.contains("overlap"), "{where_} {how}, {media}: {err}");
                }
                let left = std::fs::read_dir(&state).unwrap().count();
                assert_eq!(left, 0, "{where_}, {media}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Chunk selection skips non-chunk layers. Local and registry restores reject
    /// unknown chunk types before writing output. Rejected registry restores request no blobs.
    #[test]
    fn a_chunk_of_an_unknown_kind_is_refused_not_skipped() {
        let layer = |media: &str| OciDescriptor {
            media_type: media.to_string(),
            digest: sha256_hex(media.as_bytes()),
            ..Default::default()
        };
        let known = vec![
            layer(CHUNK_MEDIA_TYPE_RAW),
            layer(KERNEL_MEDIA_TYPE),
            layer(CHUNK_MEDIA_TYPE),
            layer(INITRD_MEDIA_TYPE),
            layer(&format!("{CHUNK_MEDIA_TYPE_RAW}ed")),
        ];
        let chunks = chunk_layers(known).unwrap();
        let media: Vec<&str> = chunks.iter().map(|c| c.media_type.as_str()).collect();
        assert_eq!(media, [CHUNK_MEDIA_TYPE_RAW, CHUNK_MEDIA_TYPE]);
        let newer = &format!("{CHUNK_MEDIA_TYPE_RAW}.lz5");
        let err = chunk_layers(vec![layer(CHUNK_MEDIA_TYPE_RAW), layer(newer)]).unwrap_err();
        assert!(format!("{err:#}").contains("cannot read"), "{err:#}");

        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("unknown-chunk");
        let root = dir.join("store");
        let store = Arc::new(vk_registry::Store::new(root.clone()).unwrap());
        let (proxy, requests) =
            recording_proxy(serve_store(store.clone(), vk_registry::auth::Auth::None));
        let remote = Registry::for_share(proxy, true, None, String::new(), None, None, None);
        let local = local_registry(&root);

        let raw = compressible(70_000, 12);
        let chunk_digest = store.put_blob(&raw).unwrap();
        let config = serde_json::to_vec(&BundleConfig {
            total_size: raw.len() as u64,
            chunk_count: 1,
            boot_kind: "generic-disk".to_string(),
            compression: "zstd".to_string(),
            has_kernel: false,
            has_initrd: false,
            run_config: None,
            meta: None,
        })
        .unwrap();
        let config_digest = store.put_blob(&config).unwrap();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {"mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config.len()},
            "layers": [{
                "mediaType": newer,
                "digest": chunk_digest,
                "size": raw.len(),
                "annotations": {ANN_OFFSET: "0", ANN_LENGTH: raw.len().to_string()},
            }],
        });
        let digest = plant_manifest(&root, "img", "t", &serde_json::to_vec(&manifest).unwrap());

        let img = dir.join("state/registry/img");
        std::fs::create_dir_all(&img).unwrap();
        let (pulled, view) = (img.join("pulled.ext4"), img.join("view.vk_ro_img"));
        let refused = |err: anyhow::Error| {
            let msg = format!("{err:#}");
            assert!(
                msg.contains(&format!("img@{digest}")) && msg.contains("cannot read"),
                "{msg}"
            );
        };
        let (client, auth) = client(&remote).unwrap();
        let image = make_digest_ref(&remote, "img", &digest).unwrap();
        let dest = img.join(&digest[7..]);
        refused(
            block_on(pull_into(
                &client,
                &auth,
                &image,
                "img",
                &digest,
                &held(&dest),
                "img",
                &Arc::default(),
                &ChunkCache::create(tier_above(&dest)).unwrap(),
            ))
            .unwrap_err(),
        );
        assert!(!dest.exists() && !dest.with_extension("tmp").exists());
        for rg in [&remote, &local] {
            refused(try_pull_ext4(rg, "img", "t", &pulled, "img").unwrap_err());
            assert!(!pulled.exists());
            refused(
                try_pull_ext4_lazy(rg, "img", "t", &view, "img", None, None)
                    .err()
                    .unwrap(),
            );
            assert!(!view.exists());
            refused(fetch_bundle(rg, "img", "t").err().unwrap());
        }
        let asked = requests.lock().unwrap().clone();
        assert!(!asked.is_empty());
        assert!(!asked.iter().any(|r| r.contains("/blobs/")), "{asked:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A legacy entry needs a link in the directory selected by its media type to count as a hit.
    #[test]
    fn a_top_level_chunk_is_linked_or_missed() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = retry_tmpdir("legacy-chunk");
        let cache = dir.join("chunks");
        std::fs::create_dir_all(&cache).unwrap();
        let layer = |media: &str, hex: &str| OciDescriptor {
            media_type: media.to_string(),
            digest: format!("sha256:{hex}"),
            ..Default::default()
        };
        let (raw_hex, frame_hex) = ("ab".repeat(32), "cd".repeat(32));
        for hex in [&raw_hex, &frame_hex] {
            std::fs::write(cache.join(hex), b"chunk").unwrap();
        }
        let raw = layer(CHUNK_MEDIA_TYPE_RAW, &raw_hex);
        let sha256 = chunk_codec_dir(&cache, VK_RO_IMG_CODEC_RAW);
        std::fs::create_dir_all(&sha256).unwrap();
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let perms = std::fs::Permissions::from_mode;
            std::fs::set_permissions(&sha256, perms(0o555)).unwrap();
            assert_eq!(find_cached_chunk(&cache, &raw_hex, &raw).unwrap(), None);
            std::fs::set_permissions(&sha256, perms(0o755)).unwrap();
        }
        assert_eq!(
            find_cached_chunk(&cache, &raw_hex, &raw).unwrap(),
            Some((
                VK_RO_IMG_CODEC_RAW,
                chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &raw_hex)
            ))
        );
        let frame = layer(CHUNK_MEDIA_TYPE, &frame_hex);
        assert_eq!(
            find_cached_chunk(&cache, &frame_hex, &frame).unwrap(),
            Some((
                VK_RO_IMG_CODEC_ZSTD,
                chunk_path(&cache, VK_RO_IMG_CODEC_ZSTD, &frame_hex)
            ))
        );
        for (codec, hex) in [
            (VK_RO_IMG_CODEC_RAW, &raw_hex),
            (VK_RO_IMG_CODEC_ZSTD, &frame_hex),
        ] {
            let linked = std::fs::metadata(chunk_path(&cache, codec, hex)).unwrap();
            assert_eq!(
                linked.ino(),
                std::fs::metadata(cache.join(hex)).unwrap().ino()
            );
        }
        // Linking into a shard records that the cache holds shards.
        assert!(ChunkCache::needs_sharded_reader(&dir));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A chunk a `vk` up to 0.141.x left directly in its codec directory is found there, not
    /// fetched again; one in its shard is found first.
    #[test]
    fn a_chunk_of_any_generation_is_found() {
        let dir = retry_tmpdir("unsharded-chunk");
        let cache = dir.join("chunks");
        let layer = |hex: &str| OciDescriptor {
            media_type: CHUNK_MEDIA_TYPE_RAW.to_string(),
            digest: format!("sha256:{hex}"),
            ..Default::default()
        };
        let hex = "ef".repeat(32);
        let unsharded = chunk_codec_dir(&cache, VK_RO_IMG_CODEC_RAW).join(&hex);
        std::fs::create_dir_all(unsharded.parent().unwrap()).unwrap();
        std::fs::write(&unsharded, b"chunk").unwrap();
        assert_eq!(
            find_cached_chunk(&cache, &hex, &layer(&hex)).unwrap(),
            Some((VK_RO_IMG_CODEC_RAW, unsharded.clone()))
        );
        assert!(!chunk_mark(&cache).exists());
        publish_chunk(&cache, &hex, VK_RO_IMG_CODEC_RAW, b"chunk").unwrap();
        let sharded = chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &hex);
        assert!(sharded.ends_with(format!("blobs/sha256/ef/{hex}")));
        assert_eq!(
            find_cached_chunk(&cache, &hex, &layer(&hex)).unwrap(),
            Some((VK_RO_IMG_CODEC_RAW, sharded.clone()))
        );
        assert!(ChunkCache::needs_sharded_reader(&dir));
        // A hit in a shard of a cache whose layout file is gone records it again.
        let mark = chunk_mark(&cache);
        std::fs::remove_file(&mark).unwrap();
        assert_eq!(
            find_cached_chunk(&cache, &hex, &layer(&hex)).unwrap(),
            Some((VK_RO_IMG_CODEC_RAW, sharded))
        );
        assert!(mark.is_file());
        // A file where the shard goes is no miss, which a lazy view would not read past.
        let other = "e0".repeat(32);
        let unsharded = chunk_codec_dir(&cache, VK_RO_IMG_CODEC_RAW).join(&other);
        std::fs::write(&unsharded, b"chunk").unwrap();
        let zstd = chunk_codec_dir(&cache, VK_RO_IMG_CODEC_ZSTD);
        std::fs::create_dir_all(&zstd).unwrap();
        std::fs::write(zstd.join("e0"), b"").unwrap();
        let err = find_cached_chunk(&cache, &other, &layer(&other)).unwrap_err();
        assert!(format!("{err:#}").contains("looking for chunk"), "{err:#}");
        // As is a directory where the chunk goes.
        std::fs::remove_file(zstd.join("e0")).unwrap();
        std::fs::create_dir_all(chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &other)).unwrap();
        let err = find_cached_chunk(&cache, &other, &layer(&other)).unwrap_err();
        assert!(format!("{err:#}").contains("not a file"), "{err:#}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A cache is recorded as holding shards, durably, before a chunk goes into one, once per
    /// handle: a layout file found, which another writer may have made and not synced, is
    /// synced too, on a hit as well. One removed with its cache under the handle is made again.
    #[test]
    fn a_cache_is_marked_durably_once_per_handle() {
        use chunkcache::hook;
        let dir = retry_tmpdir("chunk-mark");
        let cache = dir.join("chunks");
        let mark = chunk_mark(&cache);
        std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
        std::fs::write(&mark, b"").unwrap();
        let marked = Arc::new(AtomicU64::new(0));
        let opened = || {
            let hooks = vk_fs::Hooks::new();
            let marked = Arc::clone(&marked);
            hooks.on(hook::MARKED, move || {
                marked.fetch_add(1, Ordering::Relaxed);
                Ok(())
            });
            let tier = vk_fs::Dir::open(&dir).unwrap().with_hooks(hooks);
            ChunkCache::new_in(Arc::new(tier)).unwrap()
        };
        let times = || marked.load(Ordering::Relaxed);
        let (hex, other) = ("d4".repeat(32), "d5".repeat(32));
        let handle = opened();
        handle.publish(&hex, VK_RO_IMG_CODEC_RAW, b"chunk").unwrap();
        assert_eq!(times(), 1);
        handle
            .publish(&other, VK_RO_IMG_CODEC_RAW, b"chunk")
            .unwrap();
        assert_eq!(times(), 1, "once for a handle");
        let layer = OciDescriptor {
            media_type: CHUNK_MEDIA_TYPE_RAW.to_string(),
            digest: format!("sha256:{hex}"),
            ..Default::default()
        };
        assert!(opened().find(&hex, &layer).unwrap().is_some());
        assert_eq!(times(), 2, "another handle, on a hit");
        std::fs::remove_dir_all(mark.parent().unwrap()).unwrap();
        handle.publish(&hex, VK_RO_IMG_CODEC_RAW, b"chunk").unwrap();
        assert!(mark.is_file(), "the shards made again are marked again");
        // Its layout file gone alone, then the whole directory replaced by one with none.
        std::fs::remove_file(&mark).unwrap();
        handle.publish(&hex, VK_RO_IMG_CODEC_RAW, b"chunk").unwrap();
        assert!(mark.is_file());
        let blobs = mark.parent().unwrap();
        std::fs::rename(blobs, dir.join("away")).unwrap();
        std::fs::create_dir_all(
            chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &other)
                .parent()
                .unwrap(),
        )
        .unwrap();
        handle
            .publish(&other, VK_RO_IMG_CODEC_RAW, b"chunk")
            .unwrap();
        assert!(mark.is_file(), "the one in its place is marked too");
        assert!(chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &other).is_file());
        assert_eq!(times(), 5);
        // Replaced again once the shard is made: the chunk goes where a layout file is.
        let hooks = vk_fs::Hooks::new();
        let (from, to) = (blobs.to_path_buf(), dir.join("away-too"));
        let shard = chunk_path(&cache, VK_RO_IMG_CODEC_RAW, &hex);
        let made = shard.parent().unwrap().to_path_buf();
        hooks.once(hook::SHARD_MADE, move || {
            std::fs::rename(&from, &to)?;
            std::fs::create_dir_all(&made)
        });
        let tier = vk_fs::Dir::open(&dir).unwrap().with_hooks(hooks);
        let raced = ChunkCache::new_in(Arc::new(tier)).unwrap();
        raced.publish(&hex, VK_RO_IMG_CODEC_RAW, b"chunk").unwrap();
        assert!(mark.is_file() && shard.is_file());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Everything in `dir`, files with their bytes, by relative path.
    fn tree(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut tree = BTreeMap::new();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(at) = dirs.pop() {
            for e in std::fs::read_dir(&at).unwrap() {
                let path = e.unwrap().path();
                let bytes = match path.is_dir() {
                    true => None,
                    false => Some(std::fs::read(&path).unwrap()),
                };
                if bytes.is_none() {
                    dirs.push(path.clone());
                }
                tree.insert(path.strip_prefix(dir).unwrap().to_path_buf(), bytes);
            }
        }
        tree
    }

    /// The registry tier replaced at any step of a publication, or before it: the layout
    /// file, the shard and the chunk are all in the directory opened, and what was put at its
    /// path is left as it was. A lookup, and the read of what it found, stay there as well.
    #[test]
    fn a_chunk_cache_stays_in_the_directory_opened() {
        use chunkcache::hook;
        let dir = retry_tmpdir("chunk-displaced");
        let (hex, codec) = ("c7".repeat(32), VK_RO_IMG_CODEC_RAW);
        let shard = format!("chunks/blobs/sha256/c7/{hex}");
        let layer = OciDescriptor {
            media_type: CHUNK_MEDIA_TYPE_RAW.to_string(),
            digest: format!("sha256:{hex}"),
            ..Default::default()
        };
        let points = [
            None,
            Some(hook::MARKED),
            Some(hook::SHARD_MADE),
            Some(hook::STAGED),
        ];
        for (i, point) in points.into_iter().enumerate() {
            let (tier, held) = (dir.join(format!("{i}/tier")), dir.join(format!("{i}/held")));
            std::fs::create_dir_all(&tier).unwrap();
            // Its chunk has the same name and length, and other bytes.
            let decoy = dir.join(format!("{i}/decoy"));
            for at in [&shard, "chunks/blobs/sha256/other", "img/d/chunks.list"] {
                std::fs::create_dir_all(decoy.join(at).parent().unwrap()).unwrap();
                std::fs::write(decoy.join(at), b"decoy").unwrap();
            }
            let before = tree(&decoy);
            let hooks = vk_fs::Hooks::new();
            let pin = vk_fs::Dir::open(&tier).unwrap().with_hooks(hooks.clone());
            let cache = ChunkCache::new_in(Arc::new(pin)).unwrap();
            let replace = {
                let (tier, held) = (tier.clone(), held.clone());
                move || {
                    std::fs::rename(&tier, &held)?;
                    std::fs::rename(&decoy, &tier)
                }
            };
            match point {
                Some(point) => hooks.once(point, replace),
                None => replace().unwrap(),
            }
            let chunk = cache.publish(&hex, codec, b"chunk").unwrap();
            assert!(chunk.is_file().unwrap());
            assert_eq!(std::fs::read(held.join(&shard)).unwrap(), b"chunk");
            assert!(chunk_mark(&held.join("chunks")).is_file());
            let staged = std::fs::read_dir(held.join(&shard).parent().unwrap()).unwrap();
            assert_eq!(staged.count(), 1, "no staging file is left");
            let (found, chunk) = cache.find(&hex, &layer).unwrap().unwrap();
            assert_eq!((found, chunk.read().unwrap()), (codec, b"chunk".to_vec()));
            assert_eq!(tree(&tier), before, "{point:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// No chunk is found, or published, through a symlink below the tier: at the cache, a
    /// codec directory, a shard, the chunk or the layout file.
    #[test]
    fn a_chunk_cache_follows_no_symlink() {
        let dir = retry_tmpdir("chunk-links");
        let (hex, codec) = ("b9".repeat(32), VK_RO_IMG_CODEC_RAW);
        let layer = OciDescriptor {
            media_type: CHUNK_MEDIA_TYPE_RAW.to_string(),
            digest: format!("sha256:{hex}"),
            ..Default::default()
        };
        let shard = Path::new("chunks/blobs/sha256/b9");
        for (i, link) in ["chunks", "chunks/blobs", "chunks/blobs/sha256"]
            .into_iter()
            .map(PathBuf::from)
            .chain([shard.to_path_buf(), shard.join(&hex)])
            .enumerate()
        {
            let (tier, outside) = (dir.join(format!("{i}")), dir.join(format!("{i}-outside")));
            publish_chunk(&tier.join("chunks"), &hex, codec, b"chunk").unwrap();
            std::fs::rename(tier.join(&link), &outside).unwrap();
            std::os::unix::fs::symlink(&outside, tier.join(&link)).unwrap();
            let there = |at: &Path| match at.is_dir() {
                true => tree(at),
                false => [(PathBuf::new(), Some(std::fs::read(at).unwrap()))].into(),
            };
            let before = there(&outside);
            let cache = chunk_cache(&tier.join("chunks"));
            assert!(cache.find(&hex, &layer).is_err(), "{link:?}");
            if link != shard.join(&hex) {
                let other = "b9".to_string() + &"0a".repeat(31);
                assert!(cache.publish(&other, codec, b"other").is_err(), "{link:?}");
            }
            assert_eq!(there(&outside), before, "{link:?}");
        }
        let tier = dir.join("mark");
        let mark = chunk_mark(&tier.join("chunks"));
        std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(dir.join("marked"), &mark).unwrap();
        assert!(publish_chunk(&tier.join("chunks"), &hex, codec, b"chunk").is_err());
        assert!(!dir.join("marked").exists());
        assert!(ChunkCache::needs_sharded_reader(&tier));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every generation of the cache is listed, and nothing else: a chunk in a shard, one
    /// directly in a codec directory, one at the root, a staging file; not the layout file,
    /// nor a directory other than a shard.
    #[test]
    fn every_chunk_file_is_listed_once() {
        let dir = retry_tmpdir("chunk-listing");
        let cache = dir.join("chunks");
        let (a, b, c) = ("a1".repeat(32), "b2".repeat(32), "c3".repeat(32));
        publish_chunk(&cache, &a, VK_RO_IMG_CODEC_ZSTD, b"a").unwrap();
        let raw = chunk_codec_dir(&cache, VK_RO_IMG_CODEC_RAW);
        std::fs::create_dir_all(raw.join("not-a-shard")).unwrap();
        std::fs::write(raw.join("not-a-shard").join(&c), b"c").unwrap();
        std::fs::write(raw.join(&b), b"b").unwrap();
        std::fs::write(cache.join(&c), b"c").unwrap();
        let staged = image::staging_chunk_name(&a);
        std::fs::write(
            chunk_path(&cache, VK_RO_IMG_CODEC_ZSTD, &a).with_file_name(&staged),
            b"",
        )
        .unwrap();
        // A shard there already gets the cache marked all the same.
        std::fs::remove_file(chunk_mark(&cache)).unwrap();
        publish_chunk(&cache, &a, VK_RO_IMG_CODEC_ZSTD, b"a").unwrap();
        assert!(ChunkCache::needs_sharded_reader(&dir));
        let mut seen = Vec::new();
        let list = |seen: &mut Vec<PathBuf>| {
            chunk_cache(&cache).for_each_file(|f| {
                let path = PathBuf::from(f.at().to_string());
                assert_eq!(path.file_name().unwrap(), f.name());
                seen.push(path.strip_prefix(&cache).unwrap().to_path_buf());
            })
        };
        list(&mut seen).unwrap();
        seen.sort();
        let mut want: Vec<PathBuf> = [
            format!("blobs/zstd/a1/{a}"),
            format!("blobs/zstd/a1/{staged}"),
            format!("blobs/sha256/{b}"),
            c.clone(),
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        want.sort();
        assert_eq!(seen, want);
        // A directory that cannot be listed is an error, the rest listed all the same.
        std::fs::rename(&raw, dir.join("raw")).unwrap();
        std::os::unix::fs::symlink(dir.join("raw"), &raw).unwrap();
        seen.clear();
        assert!(list(&mut seen).is_err());
        seen.sort();
        want.retain(|p| !p.starts_with("blobs/sha256"));
        assert_eq!(seen, want);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Lazy and eager HTTP restores share downloads in either order for both digest formats.
    /// The cache preserves each chunk byte for byte from blobs/zstd or blobs/sha256 in the
    /// registry. Eager restores decode each stored frame once. Cold lazy restores decode only
    /// frames named by their raw digest. Warm lazy restores read no chunk files. Legacy flat
    /// entries supply the same chunks through hard links and still serve their original view.
    #[test]
    fn restores_share_one_chunk_cache_with_older_vk() {
        use std::os::unix::fs::MetadataExt;
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("chunk-cache");
        std::fs::create_dir_all(&dir).unwrap();
        // Incompressible, then runs: chunks the registry stores either way.
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut data: Vec<u8> = (0..10 << 20)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        data.extend((0..6u32 << 20).map(|i| (i / 4096) as u8));
        let ext4 = dir.join("runner.ext4");
        std::fs::write(&ext4, &data).unwrap();

        for transparent in [true, false] {
            let root = dir.join(format!("store-{transparent}"));
            let store = Arc::new(vk_registry::Store::new(root.clone()).unwrap());
            let url = serve_store(store.clone(), vk_registry::auth::Auth::None);
            let share = |url| {
                Registry::for_share(
                    url,
                    true,
                    None,
                    String::new(),
                    None,
                    None,
                    Some(transparent),
                )
            };
            // Push directly because the recording proxy only forwards requests without bodies.
            // A transparent push uploads frames, which the registry keeps whatever their size;
            // the store itself keeps an incompressible chunk raw.
            let pusher = if transparent {
                local_registry(&root)
            } else {
                share(url.clone())
            };
            push_ext4(&pusher, "img", "t", &ext4, "generic-disk").unwrap();
            let (proxy, requests) = recording_proxy(url);
            let rg = share(proxy);
            let bundle = fetch_bundle(&rg, "img", "t").unwrap().unwrap();
            let media = if transparent {
                CHUNK_MEDIA_TYPE_RAW
            } else {
                CHUNK_MEDIA_TYPE
            };
            assert!(bundle.chunks.iter().all(|c| c.media_type == media));
            let hexes: Vec<&str> = bundle.chunks.iter().map(|c| &c.digest[7..]).collect();
            // Each chunk as the registry stores it, and the cache directory it belongs in.
            let stored: Vec<(u8, Vec<u8>)> = hexes
                .iter()
                .map(
                    |h| match std::fs::read(stored_blob(&root, "blobs/zstd", h)) {
                        Ok(frame) => (VK_RO_IMG_CODEC_ZSTD, frame),
                        Err(_) => {
                            let blob =
                                std::fs::read(stored_blob(&root, "blobs/sha256", h)).unwrap();
                            (received_codec(&bundle.chunks[0]), blob)
                        }
                    },
                )
                .collect();
            let frames = stored
                .iter()
                .filter(|(codec, _)| *codec == VK_RO_IMG_CODEC_ZSTD)
                .count() as u64;
            if transparent {
                assert!(0 < frames && frames < hexes.len() as u64, "{frames}");
            } else {
                assert_eq!(frames, hexes.len() as u64);
            }
            // Count chunk GETs since the last call and check that each offered zstd.
            let chunk_gets = || {
                let mut log = requests.lock().unwrap();
                let gets: Vec<_> = log
                    .drain(..)
                    .filter(|r| r.starts_with("GET ") && hexes.iter().any(|h| r.contains(h)))
                    .collect();
                assert!(gets.iter().all(|r| r.ends_with(" +zstd")), "{gets:?}");
                gets.len()
            };
            // Count decodes and chunk reads for a restore into `state/img/` using `state/chunks`.
            let restore = |state: &Path, lazy: bool| {
                let img = state.join("img");
                std::fs::create_dir_all(&img).unwrap();
                let out = img.join("restored.raw");
                let pool = Arc::new(ChunkPool::default());
                if lazy {
                    let view = img.join("view.vk_ro_img");
                    let (_, dir) = block_on(try_pull_ext4_lazy_async(
                        &rg,
                        "img",
                        "t",
                        ViewTo::Path(&view),
                        "img",
                        None,
                        &pool,
                    ))
                    .unwrap()
                    .unwrap();
                    let manifest = crate::qcow2::ViewManifest::read(&view).unwrap();
                    assert!(dir.same(&Dir::open(manifest.cache_dir()).unwrap()).unwrap());
                    crate::qcow2::materialize_to_raw(&view, &out, &ChunkDirs::default()).unwrap();
                } else {
                    block_on(try_pull_ext4_async(&rg, "img", "t", &out, "img", &pool))
                        .unwrap()
                        .unwrap();
                }
                assert!(std::fs::read(&out).unwrap() == data, "lazy: {lazy}");
                (pool.decodes(), pool.reads())
            };
            let n = hexes.len() as u64;

            for lazy_first in [true, false] {
                let state = dir.join(format!("state-{transparent}-{lazy_first}"));
                chunk_gets();
                let cold = restore(&state, lazy_first);
                assert_eq!(chunk_gets(), hexes.len());
                let warm = restore(&state, !lazy_first);
                assert_eq!(
                    chunk_gets(),
                    0,
                    "the second restore reads the first's cache"
                );
                let (lazy, eager) = if lazy_first {
                    (cold, warm)
                } else {
                    (warm, cold)
                };
                // A cold lazy restore decodes a frame only to verify it.
                let lazy_decodes = if lazy_first && transparent { frames } else { 0 };
                assert_eq!(lazy, (lazy_decodes, 0), "lazy, first: {lazy_first}");
                let eager_reads = if lazy_first { n } else { 0 };
                assert_eq!(eager, (frames, eager_reads), "eager, first: {lazy_first}");
                let cache = state.join("chunks");
                for (h, (codec, blob)) in hexes.iter().zip(&stored) {
                    let kept = std::fs::read(chunk_path(&cache, *codec, h)).unwrap();
                    assert!(kept == *blob, "kept as the registry stores it");
                    assert!(!cache.join(h).exists());
                    if *codec == VK_RO_IMG_CODEC_ZSTD {
                        let raw = chunk_path(&cache, VK_RO_IMG_CODEC_RAW, h);
                        assert!(!raw.exists(), "a frame is never kept decoded");
                    }
                }
            }

            // Recreate an older flat view and its top-level chunks as an older vk received
            // them: decoded unless the digest names the frame.
            let codec = received_codec(&bundle.chunks[0]);
            let state = dir.join(format!("state-{transparent}-older"));
            let cache = state.join("chunks");
            std::fs::create_dir_all(&cache).unwrap();
            let mut chunks = Vec::new();
            for c in &bundle.chunks {
                let hex = &c.digest[7..];
                std::fs::write(cache.join(hex), store.get_blob(hex).unwrap().unwrap()).unwrap();
                let (offset, length) = chunk_bounds(c, bundle.total_size).unwrap();
                chunks.push(LazyChunk {
                    offset,
                    length: u32::try_from(length).unwrap(),
                    codec,
                    digest: digest_bytes(&c.digest).unwrap(),
                });
            }
            chunks.sort_unstable_by_key(|c| c.offset);
            let older = state.join("img/older.vk_ro_img");
            write_vk_ro_img(
                &older,
                bundle.total_size,
                VK_RO_IMG_LAYOUT_FLAT,
                &cache,
                &chunks,
            )
            .unwrap();
            chunk_gets();
            restore(&state, true);
            restore(&state, false);
            assert_eq!(
                chunk_gets(),
                0,
                "what an older vk cached is not downloaded again"
            );
            for h in &hexes {
                let old = std::fs::metadata(cache.join(h)).unwrap();
                let new = std::fs::metadata(chunk_path(&cache, codec, h)).unwrap();
                assert_eq!((old.dev(), old.ino()), (new.dev(), new.ino()), "linked");
            }
            let out = state.join("img/older.raw");
            crate::qcow2::materialize_to_raw(&older, &out, &ChunkDirs::default()).unwrap();
            assert!(std::fs::read(&out).unwrap() == data);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// For both digest formats, a cold restore downloads each distinct chunk once, even
    /// when concurrent restores share the cache. An eager restore decodes each compressed
    /// chunk once for all its offsets.
    #[test]
    fn a_repeated_chunk_is_downloaded_and_decoded_once() {
        use std::collections::{BTreeMap, BTreeSet};
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("repeated-chunks");
        std::fs::create_dir_all(&dir).unwrap();
        // Repeat the same mix of incompressible bytes and runs to produce duplicate chunks.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut part: Vec<u8> = (0..6 << 20)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        part.extend((0..3u32 << 20).map(|i| (i / 4096) as u8));
        let data = part.repeat(3);
        let ext4 = dir.join("runner.ext4");
        std::fs::write(&ext4, &data).unwrap();

        for transparent in [true, false] {
            let root = dir.join(format!("store-{transparent}"));
            let store = Arc::new(vk_registry::Store::new(root.clone()).unwrap());
            let url = serve_store(store, vk_registry::auth::Auth::None);
            let share = |url| {
                Registry::for_share(
                    url,
                    true,
                    None,
                    String::new(),
                    None,
                    None,
                    Some(transparent),
                )
            };
            let pusher = if transparent {
                local_registry(&root)
            } else {
                share(url.clone())
            };
            push_ext4(&pusher, "img", "t", &ext4, "generic-disk").unwrap();
            let (proxy, requests) = recording_proxy(url);
            let rg = share(proxy);
            let bundle = fetch_bundle(&rg, "img", "t").unwrap().unwrap();
            let hexes: Vec<String> = bundle.chunks.iter().map(|c| c.digest[7..].into()).collect();
            let distinct: BTreeSet<&String> = hexes.iter().collect();
            assert!(
                distinct.len() < hexes.len(),
                "the image repeats chunks: {:?}",
                bundle
                    .chunks
                    .iter()
                    .map(|c| (c.digest[7..15].to_string(), c.annotations.clone()))
                    .collect::<Vec<_>>()
            );
            let frames = match transparent {
                // The store keeps an incompressible chunk raw.
                true => distinct
                    .iter()
                    .filter(|h| stored_blob(&root, "blobs/zstd", h).exists())
                    .count() as u64,
                // Every blob is a frame.
                false => distinct.len() as u64,
            };
            // How often each chunk was downloaded since the last call.
            let downloads = || {
                let mut log = requests.lock().unwrap();
                let mut n = BTreeMap::new();
                for r in log.drain(..).filter(|r| r.starts_with("GET ")) {
                    if let Some(h) = distinct.iter().find(|h| r.contains(h.as_str())) {
                        *n.entry(h.to_string()).or_insert(0) += 1;
                    }
                }
                n
            };
            let once: BTreeMap<String, i32> = distinct.iter().map(|h| (h.to_string(), 1)).collect();
            // Restores under state/img share state/chunks. Count decodes and chunk-file reads.
            let restore = |state: &Path, to: &str, lazy: bool| {
                let img = state.join("img");
                std::fs::create_dir_all(&img).unwrap();
                let out = img.join(format!("{to}.raw"));
                let pool = Arc::new(ChunkPool::default());
                if lazy {
                    let view = img.join(format!("{to}.vk_ro_img"));
                    block_on(try_pull_ext4_lazy_async(
                        &rg,
                        "img",
                        "t",
                        ViewTo::Path(&view),
                        "img",
                        None,
                        &pool,
                    ))
                    .unwrap()
                    .unwrap();
                    crate::qcow2::materialize_to_raw(&view, &out, &ChunkDirs::default()).unwrap();
                } else {
                    block_on(try_pull_ext4_async(&rg, "img", "t", &out, "img", &pool))
                        .unwrap()
                        .unwrap();
                }
                assert!(std::fs::read(&out).unwrap() == data, "lazy: {lazy}");
                (pool.decodes(), pool.reads())
            };
            downloads();

            let state = dir.join(format!("state-{transparent}-lazy"));
            let lazy_decodes = if transparent { frames } else { 0 };
            let cold = restore(&state, "cold", true);
            assert_eq!(downloads(), once, "cold lazy");
            assert_eq!(cold, (lazy_decodes, 0));
            let n = distinct.len() as u64;
            assert_eq!(restore(&state, "warm", false), (frames, n));
            assert!(downloads().is_empty());

            let state = dir.join(format!("state-{transparent}-eager"));
            let cold = restore(&state, "cold", false);
            assert_eq!(downloads(), once, "cold eager");
            assert_eq!(cold, (frames, 0));

            let state = dir.join(format!("state-{transparent}-both"));
            let (restore, state) = (&restore, &state);
            std::thread::scope(|s| {
                let restores = [("a", true), ("b", true), ("c", false)]
                    .map(|(to, lazy)| s.spawn(move || restore(state, to, lazy)));
                for r in restores {
                    r.join().unwrap();
                }
            });
            assert_eq!(downloads(), once, "concurrent restores");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A registry answering a tag's resolve with a digest that is not canonical gets no bundle
    /// used: not even one already cached at the directory the digest's hex would name, which
    /// a resolve answering that hex canonically does use, asking nothing more.
    #[test]
    fn a_resolve_answering_a_non_canonical_digest_uses_no_cached_bundle() {
        install_crypto();
        let dir = retry_tmpdir("noncanonical-resolve");
        let hex = sha256_hex(b"another project's bundle")[7..].to_string();
        let cached = dir.join("registry/img").join(&hex);
        std::fs::create_dir_all(&cached).unwrap();
        std::fs::write(cached.join("runner.ext4"), b"another project's disk").unwrap();
        std::fs::write(cached.join("boot.kind"), "generic-disk").unwrap();
        let cache = ChunkCache::create(&dir.join("registry")).unwrap();

        let canonical = format!("sha256:{hex}");
        for (digest, used) in [(format!("sha256:{canonical}"), false), (canonical, true)] {
            let answer = format!(
                "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {digest}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            // oci-client's two anonymous probes of `/v2/`, then the resolve.
            let server = FakeServer::start(vec![answer; 3]);
            let rg = fake_registry(&server);
            let (client, auth) = client(&rg).unwrap();
            let got = block_on(ensure_bundle_pulled(
                &client,
                &auth,
                &rg,
                &cache,
                "img",
                &Reference::Tag("t".into()),
            ));
            if used {
                let got = got.unwrap().unwrap();
                assert_eq!((got.dir.shown(), &got.digest), (cached.as_path(), &digest));
                assert!(!got.pulled);
            } else {
                let msg = format!("{:#}", got.err().unwrap());
                assert!(
                    msg.contains(&format!("{digest:?}"))
                        && msg.contains("not sha256:<64 lowercase hex>"),
                    "{msg}"
                );
            }
            let seen = server.seen();
            let asked: Vec<_> = seen
                .iter()
                .map(|r| (r.method.as_str(), r.path.as_str()))
                .collect();
            assert_eq!(
                asked,
                [
                    ("GET", "/v2/"),
                    ("GET", "/v2/"),
                    ("HEAD", "/v2/repo/img/manifests/t")
                ]
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tier replaced during a pull: the bundle is staged and promoted in the tier opened,
    /// nothing is made or removed in the one at the path, and the caller gets no path into it.
    /// A symlink where the image's directory goes is refused, its target left alone.
    #[test]
    fn a_pull_stays_in_the_tier_it_opened() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("displaced-pull");
        let root = dir.join("store");
        let ext4 = dir.join("image.ext4");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        let digest = push_ext4(&local_registry(&root), "img", "t", &ext4, "generic-disk").unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        let (client, auth) = client(&rg).unwrap();
        let (tier, away, decoy) = (dir.join("tier"), dir.join("away"), dir.join("decoy"));
        std::fs::create_dir_all(&tier).unwrap();
        let bundle = Path::new("img").join(&digest[7..]);
        // What a pull by path would remove: a bundle not whole, and a staging.
        for name in [bundle.clone(), bundle.with_extension("tmp")] {
            std::fs::create_dir_all(decoy.join(&name)).unwrap();
            std::fs::write(decoy.join(&name).join("runner.ext4"), b"decoy").unwrap();
        }
        let before = tree(&decoy);
        let pull = |cache: &ChunkCache| {
            let reference = Reference::Digest(digest.clone());
            block_on(ensure_bundle_pulled(
                &client, &auth, &rg, cache, "img", &reference,
            ))
            .map(|b| b.unwrap().dir.shown().to_path_buf())
        };

        let hooks = vk_fs::Hooks::new();
        let (from, to) = (tier.clone(), away.clone());
        hooks.once(vk_fs::dir::hook::PARENT, move || {
            std::fs::rename(&from, &to)?;
            std::fs::rename(&decoy, &from)
        });
        let pin = Dir::open(&tier).unwrap().with_hooks(hooks);
        let err = pull(&ChunkCache::new_in(Arc::new(pin)).unwrap()).unwrap_err();
        assert!(
            format!("{err:#}").contains("replaced or removed"),
            "{err:#}"
        );
        assert_eq!(tree(&tier), before);
        let image = away.join(&bundle).join("runner.ext4");
        assert_eq!(std::fs::read(image).unwrap(), vec![7; 4096]);

        std::fs::remove_dir_all(away.join("img")).unwrap();
        std::os::unix::fs::symlink(tier.join("img"), away.join("img")).unwrap();
        let err = pull(&ChunkCache::create(&away).unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
        assert_eq!(tree(&tier), before);

        // In a tier that stays, what is not whole there is replaced.
        let path = pull(&ChunkCache::create(&tier).unwrap()).unwrap();
        assert_eq!(path, tier.join(&bundle));
        assert_eq!(
            std::fs::read(path.join("runner.ext4")).unwrap(),
            vec![7; 4096]
        );
        assert!(!path.with_extension("tmp").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A store serving one bundle, `img`, whose disk is a page of sevens: its registry and the
    /// digest.
    fn served_bundle(dir: &Path) -> (Registry, String) {
        let _ = vk_tls::install_default();
        let (root, ext4) = (dir.join("store"), dir.join("image.ext4"));
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        let digest = push_ext4(&local_registry(&root), "img", "t", &ext4, "generic-disk").unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        (rg, digest)
    }

    /// A resolved bundle is referenced: neither the sweep after its own pull nor another takes
    /// it with no idle window, until the reference goes. Nothing is read or written through a
    /// symlink where its files go.
    #[test]
    fn a_resolved_bundle_stays_until_it_is_let_go() {
        let dir = crate::testtmp::Scratch::dir("vk-resolved-stays");
        let (rg, digest) = served_bundle(&dir);
        let state = dir.join("state");
        let cfg = Config {
            image_cache_idle_secs: Some(0),
            ..Config::default()
        };
        let resolve = || {
            let reference = Reference::Digest(digest.clone());
            block_on(resolve_async(&cfg, &state, &rg, "img", reference))
        };
        let sweep = || image::gc_idle(&state.join("registry"), std::time::Duration::ZERO);
        for how in ["pulled", "found"] {
            let (ResolvedImage::Disk { rootfs, guard, .. }, _) = resolve().unwrap();
            sweep();
            assert_eq!(std::fs::read(&rootfs).unwrap(), vec![7; 4096], "{how}");
            if how == "found" {
                drop(guard);
                sweep();
                assert!(!rootfs.exists());
            }
        }

        let (ResolvedImage::Disk { rootfs, guard, .. }, bundle) = resolve().unwrap();
        drop(guard);
        let other = dir.join("other");
        std::fs::write(&other, "{}").unwrap();
        for name in [".used", "runner.ext4.json"] {
            let _ = std::fs::remove_file(bundle.join(name));
            std::os::unix::fs::symlink(&other, bundle.join(name)).unwrap();
        }
        let err = resolve().err().unwrap();
        assert!(format!("{err:#}").contains("runner.ext4.json"), "{err:#}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "{}");
        assert!(rootfs.exists());
    }

    /// A bundle evicted once found, before it is opened, is pulled again; one evicted every time
    /// is an error saying so.
    #[test]
    fn a_bundle_evicted_before_it_is_opened_is_pulled_again() {
        let dir = crate::testtmp::Scratch::dir("vk-pull-evicted");
        let (rg, digest) = served_bundle(&dir);
        let (client, auth) = client(&rg).unwrap();
        let tier = dir.join("tier");
        std::fs::create_dir(&tier).unwrap();
        let hooks = vk_fs::Hooks::new();
        let pin = Dir::open(&tier).unwrap().with_hooks(hooks.clone());
        let cache = ChunkCache::new_in(Arc::new(pin)).unwrap();
        let reference = Reference::Digest(digest.clone());
        let pull = || {
            block_on(reference_bundle(
                &client, &auth, &rg, &cache, "img", &reference,
            ))
        };
        drop(pull().unwrap());

        let bundle = tier.join("img").join(&digest[7..]);
        let evict = {
            let bundle = bundle.clone();
            move || std::fs::remove_dir_all(&bundle)
        };
        hooks.once(BUNDLE_FOUND, evict.clone());
        let (found, _guard) = pull().unwrap();
        assert!(found.pulled && bundle.join("runner.ext4").exists());
        hooks.on(BUNDLE_FOUND, evict);
        let err = format!("{:#}", pull().err().unwrap());
        assert!(err.contains("evicted as soon as pulled"), "{err}");
    }

    /// Two pulls of one bundle through two bind mounts of the tier hold two locks: one leaves the
    /// bundle the other finished, whichever has the staging directory, and clears nothing for a
    /// staging that is no longer its own.
    #[test]
    fn a_pull_leaves_the_bundle_another_finished() {
        let dir = crate::testtmp::Scratch::dir("vk-pull-raced");
        let (rg, digest) = served_bundle(&dir);
        let (client, auth) = client(&rg).unwrap();
        for (n, (finished, taken)) in [(true, true), (true, false), (false, true)]
            .into_iter()
            .enumerate()
        {
            let tier = dir.join(format!("tier{n}"));
            std::fs::create_dir(&tier).unwrap();
            let bundle = tier.join("img").join(&digest[7..]);
            let staged = bundle.with_extension("tmp");
            let hooks = vk_fs::Hooks::new();
            let (at, staging) = (bundle.clone(), staged.clone());
            hooks.once(STAGED_BUNDLE, move || {
                if taken {
                    std::fs::remove_dir_all(&staging)?;
                    std::fs::create_dir(&staging)?;
                }
                std::fs::create_dir(&at)?;
                std::fs::write(at.join("runner.ext4"), "theirs")?;
                match finished {
                    true => std::fs::write(at.join("boot.kind"), "generic-disk"),
                    false => Ok(()),
                }
            });
            let pin = Dir::open(&tier).unwrap().with_hooks(hooks);
            let cache = ChunkCache::new_in(Arc::new(pin)).unwrap();
            let reference = Reference::Digest(digest.clone());
            let pull = ensure_bundle_pulled(&client, &auth, &rg, &cache, "img", &reference);
            assert_eq!(block_on(pull).is_ok(), finished, "case {n}");
            let disk = std::fs::read_to_string(bundle.join("runner.ext4")).unwrap();
            assert_eq!(disk, "theirs", "case {n}");
            assert_eq!(staged.exists(), taken, "case {n}");
        }
    }

    /// A pull that fails leaves no staging directory, which nothing but a pull of the same
    /// bundle would remove otherwise.
    #[test]
    fn a_failed_pull_leaves_no_staging() {
        let dir = crate::testtmp::Scratch::dir("vk-pull-failed");
        let (rg, digest) = served_bundle(&dir);
        let (client, auth) = client(&rg).unwrap();
        let tier = dir.join("tier");
        std::fs::create_dir(&tier).unwrap();
        let hooks = vk_fs::Hooks::new();
        let staged = tier.join("img").join(format!("{}.tmp", &digest[7..]));
        let there = staged.clone();
        hooks.once(STAGED_BUNDLE, move || {
            assert!(there.join("runner.ext4").exists());
            Err(std::io::Error::other("stopped here"))
        });
        let pin = Dir::open(&tier).unwrap().with_hooks(hooks);
        let cache = ChunkCache::new_in(Arc::new(pin)).unwrap();
        let reference = Reference::Digest(digest);
        let pull = ensure_bundle_pulled(&client, &auth, &rg, &cache, "img", &reference);
        let err = format!("{:#}", block_on(pull).err().unwrap());
        assert!(err.contains("stopped here"), "{err}");
        assert!(!staged.exists());
    }

    /// A view pulled into a directory held is at its name only once whole, put there by a plain
    /// rename, which every filesystem has.
    #[test]
    fn a_held_view_is_placed_whole() {
        let dir = retry_tmpdir("view-placed");
        std::fs::create_dir_all(&dir).unwrap();
        let (at, tmp) = (dir.join("disk.vk_ro_img"), dir.join("disk.vk_ro_img.tmp"));
        let hooks = vk_fs::Hooks::new();
        let (placed, staged) = (at.clone(), tmp.clone());
        hooks.on(chunkcache::hook::VIEW_WRITTEN, move || {
            assert!(!placed.exists() && staged.exists());
            Err(std::io::Error::other("stopped here"))
        });
        let held = std::sync::Arc::new(Dir::open(&dir).unwrap().with_hooks(hooks.clone()));
        let (dest, cache) = (
            held.hold("disk.vk_ro_img".as_ref()),
            ChunkCache::create(&dir.join("tier")).unwrap(),
        );
        let write = || {
            let (dest, cache) = (&dest, &cache);
            ViewTo::Held { dest, cache }.write(0, &cache.path(), &[])
        };
        let err = write().unwrap_err();
        assert!(format!("{err:#}").contains("stopped here"), "{err:#}");
        assert!(!at.exists());
        std::fs::remove_file(&tmp).unwrap();
        hooks.clear(chunkcache::hook::VIEW_WRITTEN);
        std::fs::write(&at, b"replaced").unwrap();
        write().unwrap();
        assert!(!tmp.exists());
        assert!(std::fs::read(&at).unwrap().starts_with(b"VKROIMG"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A lazy restore's view reads the `chunks/` its chunks were published in, not one put in
    /// its place before the view is written.
    #[test]
    fn a_lazy_view_reads_the_cache_its_chunks_were_published_in() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("displaced-chunks");
        let root = dir.join("store");
        let ext4 = dir.join("image.ext4");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        push_ext4(&local_registry(&root), "img", "t", &ext4, "generic-disk").unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        let (tier, away) = (dir.join("tier"), dir.join("away"));
        std::fs::create_dir_all(&tier).unwrap();
        let hooks = vk_fs::Hooks::new();
        let (from, to) = (tier.join("chunks"), away.clone());
        // The image has one chunk.
        hooks.once(chunkcache::hook::STAGED, move || {
            std::fs::rename(&from, &to)?;
            std::fs::create_dir(&from)
        });
        let pin = Dir::open(&tier).unwrap().with_hooks(hooks);
        let cache = ChunkCache::new_in(Arc::new(pin)).unwrap();
        let dest = held(&dir.join("view.vk_ro_img"));
        let view = try_pull_ext4_lazy_into(&rg, "img", "t", &dest, "img", &cache)
            .unwrap()
            .unwrap();
        assert!(view.dir.same(&Dir::open(&away).unwrap()).unwrap());
        assert!(tree(&tier.join("chunks")).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An image of zeros has no chunk: its view needs the cache's directory all the same.
    #[test]
    fn an_image_of_holes_is_restored_lazily_into_a_new_cache() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("holes");
        let root = dir.join("store");
        let ext4 = dir.join("image.ext4");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&ext4, vec![0; 4096]).unwrap();
        push_ext4(&local_registry(&root), "img", "t", &ext4, "generic-disk").unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        let rg = Registry::for_share(url, true, None, String::new(), None, None, None);
        let view = dir.join("state/img/view.vk_ro_img");
        std::fs::create_dir_all(view.parent().unwrap()).unwrap();
        try_pull_ext4_lazy(&rg, "img", "t", &view, "img", None, None)
            .unwrap()
            .unwrap();
        let out = dir.join("out.raw");
        crate::qcow2::materialize_to_raw(&view, &out, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), vec![0; 4096]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn completed_stage_tags_alias_pinned_manifests_locally_and_over_http() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("completed-stage");
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("store");
        let local = local_registry(&root);
        let ext4 = dir.join("image.ext4");
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        let key = format!("snap-{:064x}", 1);
        let name = vk_registry::BUILD_CACHE_REPO;
        let digest = push_ext4(&local, name, &key, &ext4, "generic-disk").unwrap();
        // Another build has moved the mutable snapshot tag. Stage completion must
        // still record the image it actually built or restored.
        std::fs::write(&ext4, vec![8; 4096]).unwrap();
        let newer = push_ext4(&local, name, &key, &ext4, "generic-disk").unwrap();
        assert_ne!(digest, newer);
        let store = std::sync::Arc::new(vk_registry::Store::open(&root).unwrap().unwrap());
        let before = store.stats().unwrap();
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        for rg in [&local, &remote] {
            record_build_stage(rg, &key, &digest).unwrap();
            let stage_tag = vk_registry::build_stage_tag(&key).unwrap();
            assert_eq!(
                store.get_manifest(name, &stage_tag).unwrap().unwrap().0,
                digest
            );
            assert_eq!(store.get_manifest(name, &key).unwrap().unwrap().0, newer);
            let after = store.stats().unwrap();
            assert_eq!(
                after.identity_bytes + after.zstd_bytes,
                before.identity_bytes + before.zstd_bytes
            );
            assert_eq!(after.completed_stages, 1);
            assert_eq!(after.stage_data_bytes, 4096);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn remote_pushes_return_a_digest_not_the_manifest_location() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("remote-push-digest");
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("store");
        let ext4 = dir.join("image.ext4");
        std::fs::write(&ext4, vec![7; 4096]).unwrap();
        let key = format!("snap-{:064x}", 1);
        let name = vk_registry::BUILD_CACHE_REPO;
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        // Manifest PUT returns a `Location` URL. Callers need the digest to pin
        // `FROM <stage>` parents and completed-stage aliases.
        let digest = push_ext4(&remote, name, &key, &ext4, "generic-disk").unwrap();
        assert!(digest.starts_with("sha256:"), "{digest}");
        assert_eq!(store.get_manifest(name, &key).unwrap().unwrap().0, digest);
        let (layers, total) = fetch_chunks(&remote, name, &digest).unwrap().unwrap();
        assert_eq!(total, 4096);
        assert!(!layers.is_empty());
        record_build_stage(&remote, &key, &digest).unwrap();
        let stage_tag = vk_registry::build_stage_tag(&key).unwrap();
        assert_eq!(
            store.get_manifest(name, &stage_tag).unwrap().unwrap().0,
            digest
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn remote_diff_push_returns_a_digest_not_the_manifest_location() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("remote-diff-digest");
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("store");
        let name = vk_registry::BUILD_CACHE_REPO;
        let store = std::sync::Arc::new(vk_registry::Store::new(root).unwrap());
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        // A dense parent, then an untouched overlay with one dirty cluster: the diff
        // push (push_disk_diff_async) reuses the clean parent chunks and pushes only the
        // dirty one. Its manifest PUT is answered with a `Location` URL; the caller needs
        // the digest, which pins the child stage and anything derived from it.
        let base = dir.join("base.ext4");
        std::fs::write(&base, pseudo_random(16 << 20, 0x51a9)).unwrap();
        push_ext4(&remote, name, "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&remote, name, "parent").unwrap().unwrap();
        let overlay = dir.join("child.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let dirty = [(0u64, 1u64 << 20)];
        let (_layers, size, digest) = push_ext4_diff(
            &remote,
            name,
            "child",
            &overlay,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &dirty,
            &[],
            &parent_layers,
        )
        .unwrap();
        assert!(digest.starts_with("sha256:"), "{digest}");
        assert_eq!(size, total);
        assert_eq!(
            store.get_manifest(name, "child").unwrap().unwrap().0,
            digest
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A disk over a lazy view is pushed as the directory the caller holds for the view has
    /// it, not as the one at the path the view names, here with chunks of the same length:
    /// into a store and over HTTP, whole and regenerating a chunk of its parent.
    #[test]
    fn a_push_reads_the_cache_its_caller_holds() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("push-held");
        let (cache, away) = (dir.join("chunks"), dir.join("away"));
        let content = pseudo_random(4 << 20, 0x77);
        let digest: [u8; 32] = Sha256::digest(&content).into();
        let name: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        for (at, bytes) in [(&away, &content), (&cache, &pseudo_random(4 << 20, 0x78))] {
            std::fs::create_dir_all(at).unwrap();
            std::fs::write(at.join(&name), bytes).unwrap();
        }
        let view = dir.join("view.vk_ro_img");
        let chunk = LazyChunk {
            offset: 0,
            length: content.len() as u32,
            codec: VK_RO_IMG_CODEC_RAW,
            digest,
        };
        let size = content.len() as u64;
        write_vk_ro_img(&view, size, VK_RO_IMG_LAYOUT_FLAT, &cache, &[chunk]).unwrap();
        let disk = dir.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &view).unwrap();
        let mut dirs = ChunkDirs::default();
        dirs.insert(&view, Arc::new(Dir::open(&away).unwrap()));

        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("remote")).unwrap());
        let url = serve_store(store, vk_registry::auth::Auth::None);
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        for rg in [&local_registry(&dir.join("store")), &remote] {
            let push = |tag: &str, dirty: &[_], parent: &[_]| {
                let kind = "generic-disk";
                push_ext4_diff(rg, "img", tag, &disk, &dirs, kind, size, dirty, &[], parent)
                    .unwrap()
            };
            let (parent, ..) = push("whole", &[], &[]);
            push("diff", &[(0, 4096)], &parent);
            for tag in ["whole", "diff"] {
                let out = dir.join("out.raw");
                try_pull_ext4(rg, "img", tag, &out, "img").unwrap().unwrap();
                assert!(std::fs::read(&out).unwrap() == content, "{tag}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An HTTP push succeeds with the ranges from `diff_push_reads` and rejects other reads.
    #[test]
    fn remote_partial_diff_push_reads_only_its_ranges() {
        let _ = vk_tls::install_default();
        let dir = retry_tmpdir("remote-diff-partial");
        std::fs::create_dir_all(&dir).unwrap();
        let name = vk_registry::BUILD_CACHE_REPO;
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let url = spawn_registry(std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        }));
        let remote = Registry::for_share(url, true, None, String::new(), None, None, None);
        let base = dir.join("base.ext4");
        std::fs::write(&base, pseudo_random(16 << 20, 0x7a11)).unwrap();
        push_ext4(&remote, name, "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&remote, name, "parent").unwrap().unwrap();
        let overlay = dir.join("child.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let dirty = [(0u64, 1u64 << 20)];
        let reads = diff_push_reads(&parent_layers, &dirty, &[])
            .unwrap()
            .unwrap();
        let snap = dir.join("snap.qcow2");
        crate::qcow2::copy_sparse(&overlay, &snap, &reads).unwrap();
        let push = |tag: &str, readable: &[(u64, u64)]| {
            push_ext4_diff_partial(
                &remote,
                name,
                tag,
                &snap,
                &ChunkDirs::default(),
                "generic-disk",
                total,
                &dirty,
                &[],
                &parent_layers,
                readable,
            )
        };
        let err = format!("{:#}", push("short", &[]).unwrap_err());
        assert!(err.contains("is a partial snapshot missing bytes"), "{err}");
        let (_, _, digest) = push("child", &reads).unwrap();
        assert_eq!(
            store.get_manifest(name, "child").unwrap().unwrap().0,
            digest
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Build a `Registry` with the auth-relevant fields set (the rest defaulted).
    fn auth_registry(
        username: &str,
        password_file: Option<PathBuf>,
        token_file: Option<PathBuf>,
    ) -> Registry {
        Registry::for_share(
            "example.com/img".to_string(),
            false,
            None,
            username.to_string(),
            password_file,
            token_file,
            None,
        )
    }

    #[test]
    fn cred_resolves_precedence_and_reads_files() {
        let dir = crate::testtmp::root().join(format!("vk-cred-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // trailing newline/whitespace is trimmed from both files.
        let token = dir.join("token");
        std::fs::write(&token, "  tok3n\n").unwrap();
        // leading whitespace is significant for a password (trim_end only); trailing is not.
        let pass = dir.join("pass");
        std::fs::write(&pass, "  s3cret\n").unwrap();

        // neither set → None.
        assert!(matches!(
            cred(&auth_registry("", None, None)).unwrap(),
            Cred::None
        ));

        // username + password_file → Basic (password trimmed of trailing whitespace only).
        match cred(&auth_registry("u", Some(pass.clone()), None)).unwrap() {
            Cred::Basic { user, pass } => {
                assert_eq!(user, "u");
                assert_eq!(pass, "  s3cret", "trim_end keeps leading whitespace");
            }
            _ => panic!("expected Basic"),
        }

        // token_file → Bearer, trimmed both ends.
        match cred(&auth_registry("", None, Some(token.clone()))).unwrap() {
            Cred::Bearer { token } => assert_eq!(token, "tok3n"),
            _ => panic!("expected Bearer"),
        }

        // token_file wins even when a username/password is also configured.
        match cred(&auth_registry("u", Some(pass), Some(token))).unwrap() {
            Cred::Bearer { token } => assert_eq!(token, "tok3n"),
            _ => panic!("expected Bearer to win over Basic"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unusable CA must never silently fall back to the system roots.
    #[test]
    fn an_unusable_registry_ca_is_refused() {
        install_crypto();
        let dir = retry_tmpdir("bad-ca");
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        for (pem, says) in [
            (
                "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
                "parsing the registry CA",
            ),
            ("not a certificate\n", "holds no certificate"),
        ] {
            std::fs::write(&ca, pem).unwrap();
            let rg = Registry::for_share(
                "127.0.0.1:1/repo".into(),
                false,
                Some(ca.clone()),
                String::new(),
                None,
                None,
                None,
            );
            let err = client(&rg).err().unwrap();
            assert!(format!("{err:#}").contains(says), "{err:#}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cred_errors_on_missing_and_empty_token_file() {
        let dir = crate::testtmp::root().join(format!("vk-cred-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // `Cred` deliberately derives no Debug (no secret leak), so unwrap_err() is out —
        // match the error out by hand.
        let err = |r: Result<Cred>| match r {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected an error"),
        };

        // a missing token_file surfaces an error naming the path.
        let missing = dir.join("absent");
        let e = err(cred(&auth_registry("", None, Some(missing.clone()))));
        assert!(e.contains(&missing.display().to_string()), "got: {e}");

        // an empty (whitespace-only) token_file is rejected rather than sent as `Bearer `.
        let empty = dir.join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        let e = err(cred(&auth_registry("", None, Some(empty))));
        assert!(e.contains("empty"), "got: {e}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cred_maps_to_each_client_auth_type() {
        // The three consumers translate a resolved Cred to the right target variant.
        assert!(matches!(
            Cred::None.registry_auth(),
            RegistryAuth::Anonymous
        ));
        assert!(matches!(
            Cred::Bearer { token: "t".into() }.registry_auth(),
            RegistryAuth::Bearer(t) if t == "t"
        ));
        assert!(matches!(
            Cred::Basic { user: "u".into(), pass: "p".into() }.registry_auth(),
            RegistryAuth::Basic(u, p) if u == "u" && p == "p"
        ));
        assert!(matches!(
            Cred::Bearer { token: "t".into() }.client_auth(),
            vk_registry::ClientAuth::Bearer { token } if token == "t"
        ));
        assert!(matches!(
            Cred::Basic { user: "u".into(), pass: "p".into() }.client_auth(),
            vk_registry::ClientAuth::Basic { user, pass } if user == "u" && pass == "p"
        ));
        assert!(matches!(
            Cred::None.client_auth(),
            vk_registry::ClientAuth::None
        ));
    }

    /// Full local-backend round-trip through the PUBLIC dispatch: push a sparse
    /// image into a store-dir `Registry`, then exists → fetch_chunks → pull. The
    /// reassembly is byte-identical and the hole survives (never densified), all
    /// in-process — no server.
    #[test]
    fn local_store_roundtrip_is_sparse_and_byte_exact() {
        let root = crate::testtmp::Scratch::path(format!("vk-localreg-rt-{}", std::process::id()));
        let rg = local_registry(&root);
        assert!(rg.local_root().is_some(), "a path repo must route local");

        // 8 MiB data | 32 MiB hole | 8 MiB data, written sparsely.
        let head = pseudo_random(8 << 20, 0xc0ffee);
        let tail = pseudo_random(8 << 20, 0xbeef);
        let total = (48u64) << 20;
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.ext4");
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::File::create(&src).unwrap();
            f.set_len(total).unwrap();
            f.write_all_at(&head, 0).unwrap();
            f.write_all_at(&tail, 40 << 20).unwrap();
        }

        assert!(!exists(&rg, "build-cache", "k1"), "empty store has no tag");
        push_ext4(&rg, "build-cache", "k1", &src, "generic-disk").unwrap();
        assert!(exists(&rg, "build-cache", "k1"));
        let (chunks, size) = fetch_chunks(&rg, "build-cache", "k1")
            .unwrap()
            .expect("tagged");
        assert_eq!(size, total);
        assert!(chunks.len() > 1, "should split into several chunks");

        let dest = dir.join("dest.ext4");
        assert!(
            try_pull_ext4(&rg, "build-cache", "k1", &dest, "build-cache")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            std::fs::read(&src).unwrap(),
            "reassembly must match the source"
        );
        {
            use std::os::unix::fs::MetadataExt;
            let on_disk = std::fs::metadata(&dest).unwrap().blocks() * 512;
            assert!(
                on_disk + (8 << 20) < total,
                "expected a preserved hole: {on_disk} bytes on disk vs {total} logical"
            );
        }
        // an absent tag pulls nothing and reports false
        assert!(
            try_pull_ext4(
                &rg,
                "build-cache",
                "missing",
                &dir.join("no.ext4"),
                "build-cache"
            )
            .unwrap()
            .is_none()
        );
    }

    /// A local diff push over an untouched overlay reuses the clean parent chunk
    /// descriptors verbatim and still reassembles byte-exactly under the new tag.
    #[test]
    fn local_diff_push_reuses_clean_chunks() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-diff-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        // dense 16 MiB base, pushed as the parent.
        let base = dir.join("base.ext4");
        std::fs::write(&base, pseudo_random(16 << 20, 0x1234)).unwrap();
        push_ext4(&rg, "build-cache", "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&rg, "build-cache", "parent").unwrap().unwrap();
        assert!(parent_layers.len() > 2, "need several chunks to test reuse");

        // an empty qcow2 overlay (no writes) with a small dirty range: the dirty
        // chunk re-reads identical bytes (dedup hit), the rest reuse verbatim.
        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let dirty = [(0u64, 1u64 << 20)];
        let (layers, size, _digest) = push_ext4_diff(
            &rg,
            "build-cache",
            "child",
            &overlay,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &dirty,
            &[],
            &parent_layers,
        )
        .unwrap();
        assert_eq!(size, total);
        let reused = layers
            .iter()
            .filter(|l| parent_layers.iter().any(|p| p.digest == l.digest))
            .count();
        assert!(
            reused >= parent_layers.len() - 2,
            "clean chunks must be reused ({reused}/{})",
            parent_layers.len()
        );
        let dest = dir.join("child.ext4");
        assert!(
            try_pull_ext4(&rg, "build-cache", "child", &dest, "build-cache")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            std::fs::read(&base).unwrap(),
            "an untouched overlay's child must equal the base"
        );
    }

    /// A diff over a parent whose chunks the store has no longer, another being at its path,
    /// is pushed whole, what was freed since left out, or not at all from a snapshot of what the
    /// diff alone needs.
    #[test]
    fn a_diff_over_chunks_the_store_lacks_is_pushed_whole_or_refused() {
        let root = crate::testtmp::Scratch::dir("vk-localreg-replaced");
        let store = root.join("store");
        let rg = local_registry(&store);
        let (base, overlay) = (root.join("base.ext4"), root.join("ovl.qcow2"));
        let mut content = pseudo_random(16 << 20, 0x4321);
        std::fs::write(&base, &content).unwrap();
        push_ext4(&rg, "cache", "parent", &base, "generic-disk").unwrap();
        let (parent, total) = fetch_chunks(&rg, "cache", "parent").unwrap().unwrap();
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        std::fs::rename(&store, root.join("away")).unwrap();

        let dirty = [(0u64, 1u64 << 20)];
        // Freed since the parent, in no order; the overlay still reads the parent's bytes there.
        let holes = [(9u64 << 20, 64u64 << 10), (4 << 20, 64 << 10)];
        let reads = diff_push_reads(&parent, &dirty, &holes).unwrap().unwrap();
        let none = ChunkDirs::default();
        let kind = "generic-disk";
        push_ext4_diff_partial(
            &rg, "cache", "partial", &overlay, &none, kind, total, &dirty, &holes, &parent, &reads,
        )
        .unwrap_err();
        assert!(fetch_chunks(&rg, "cache", "partial").unwrap().is_none());
        push_ext4_diff(
            &rg, "cache", "whole", &overlay, &none, kind, total, &dirty, &holes, &parent,
        )
        .unwrap();
        let dest = root.join("whole.ext4");
        try_pull_ext4(&rg, "cache", "whole", &dest, "cache")
            .unwrap()
            .unwrap();
        for (start, len) in holes {
            content[start as usize..][..len as usize].fill(0);
        }
        assert!(std::fs::read(&dest).unwrap() == content);
    }

    /// A write into a parent hole needs only the new region. Check the resulting layer
    /// digests against a full-image push and verify the restored bytes.
    #[test]
    fn local_partial_diff_push_reads_writes_into_parent_holes() {
        let root = crate::testtmp::Scratch::path(format!(
            "vk-localreg-partial-hole-{}",
            std::process::id()
        ));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        // A 64 MiB base whose middle 16 MiB is a hole: the parent has no chunk there.
        let size = 64u64 << 20;
        let (gap, gap_len) = (24u64 << 20, 16u64 << 20);
        let base = dir.join("base.ext4");
        let mut want = vec![0u8; size as usize];
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::File::create(&base).unwrap();
            f.set_len(size).unwrap();
            for (o, l) in [(0, gap), (gap + gap_len, size - gap - gap_len)] {
                let bytes = pseudo_random(l as usize, o ^ 0x401e);
                f.write_all_at(&bytes, o).unwrap();
                want[o as usize..(o + l) as usize].copy_from_slice(&bytes);
            }
        }
        push_ext4(&rg, "build-cache", "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&rg, "build-cache", "parent").unwrap().unwrap();
        let covered: Vec<(u64, u64)> = parent_layers
            .iter()
            .map(|l| chunk_placement(l).unwrap())
            .collect();
        let dirty = [(gap + (4 << 20), 200_000u64)];
        assert!(
            covered
                .iter()
                .all(|&(o, l)| o + l <= dirty[0].0 || o >= dirty[0].0 + dirty[0].1),
            "the write must land where the parent has no chunk"
        );

        let image = dir.join("stage.qcow2");
        let mut w = crate::qcow2::Qcow2Writer::create(&image, size, 0o600).unwrap();
        w.import_raw(&base).unwrap();
        let fresh = pseudo_random(dirty[0].1 as usize, 0xbeef);
        w.write_at(dirty[0].0, &fresh).unwrap();
        want[dirty[0].0 as usize..(dirty[0].0 + dirty[0].1) as usize].copy_from_slice(&fresh);
        w.finish().unwrap();

        let reads = diff_push_reads(&parent_layers, &dirty, &[])
            .unwrap()
            .unwrap();
        assert_eq!(reads, dirty.to_vec(), "only the new region is read");
        let snap = dir.join("snap.qcow2");
        assert_eq!(
            crate::qcow2::copy_sparse(&image, &snap, &reads).unwrap(),
            crate::qcow2::SnapshotCopy::Sparse
        );
        let push = |tag: &str, disk: &Path, readable: Option<&[(u64, u64)]>| match readable {
            Some(r) => push_ext4_diff_partial(
                &rg,
                "build-cache",
                tag,
                disk,
                &ChunkDirs::default(),
                "generic-disk",
                total,
                &dirty,
                &[],
                &parent_layers,
                r,
            ),
            None => push_ext4_diff(
                &rg,
                "build-cache",
                tag,
                disk,
                &ChunkDirs::default(),
                "generic-disk",
                total,
                &dirty,
                &[],
                &parent_layers,
            ),
        };
        let (whole, _, _) = push("whole", &image, None).unwrap();
        let (partial, _, _) = push("partial", &snap, Some(&reads)).unwrap();
        let digests = |l: &[OciDescriptor]| l.iter().map(|d| d.digest.clone()).collect::<Vec<_>>();
        assert_eq!(digests(&partial), digests(&whole));
        let dest = dir.join("partial.ext4");
        try_pull_ext4(&rg, "build-cache", "partial", &dest, "build-cache")
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), want);
    }

    /// Push only the ranges from `diff_push_reads`. Check for the same layer digests and
    /// restored bytes as a whole-image push, and verify that other reads fail.
    #[test]
    fn local_diff_push_from_a_partial_snapshot_matches_the_whole_image() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-partial-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        let size = 64usize << 20;
        let base = dir.join("base.ext4");
        let mut want = pseudo_random(size, 0x5eed);
        std::fs::write(&base, &want).unwrap();
        push_ext4(&rg, "build-cache", "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&rg, "build-cache", "parent").unwrap().unwrap();
        assert!(
            parent_layers.len() > 6,
            "need chunks the push leaves unread"
        );

        // The stage image as a qcow2 holding every cluster, then this instruction's writes:
        // two written ranges and one freed one.
        let image = dir.join("stage.qcow2");
        let mut w = crate::qcow2::Qcow2Writer::create(&image, size as u64, 0o600).unwrap();
        w.import_raw(&base).unwrap();
        let dirty = [(3u64 << 20, 70_000u64), (40 << 20, 4096)];
        for &(o, l) in &dirty {
            let fresh = pseudo_random(l as usize, o);
            w.write_at(o, &fresh).unwrap();
            want[o as usize..(o + l) as usize].copy_from_slice(&fresh);
        }
        let holes = [(20u64 << 20, 1u64 << 16)];
        want[20 << 20..(20 << 20) + (1 << 16)].fill(0);
        w.finish().unwrap();

        let reads = diff_push_reads(&parent_layers, &dirty, &holes)
            .unwrap()
            .unwrap();
        let read: u64 = reads.iter().map(|&(_, l)| l).sum();
        assert!(read < total, "reads {read} of {total} bytes");
        let snap = dir.join("snap.qcow2");
        assert_eq!(
            crate::qcow2::copy_sparse(&image, &snap, &reads).unwrap(),
            crate::qcow2::SnapshotCopy::Sparse
        );
        let push = |tag: &str, disk: &Path, readable: Option<&[(u64, u64)]>| match readable {
            Some(r) => push_ext4_diff_partial(
                &rg,
                "build-cache",
                tag,
                disk,
                &ChunkDirs::default(),
                "generic-disk",
                total,
                &dirty,
                &holes,
                &parent_layers,
                r,
            ),
            None => push_ext4_diff(
                &rg,
                "build-cache",
                tag,
                disk,
                &ChunkDirs::default(),
                "generic-disk",
                total,
                &dirty,
                &holes,
                &parent_layers,
            ),
        };
        let (whole, _, _) = push("whole", &image, None).unwrap();
        let (partial, _, _) = push("partial", &snap, Some(&reads)).unwrap();
        let digests = |l: &[OciDescriptor]| l.iter().map(|d| d.digest.clone()).collect::<Vec<_>>();
        assert_eq!(digests(&partial), digests(&whole));
        let dest = dir.join("partial.ext4");
        try_pull_ext4(&rg, "build-cache", "partial", &dest, "build-cache")
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), want);

        // Reject uncovered chunks. Without a parent, the push needs the whole disk.
        let refused = |r: Result<(Vec<OciDescriptor>, u64, String)>| {
            let err = format!("{:#}", r.unwrap_err());
            assert!(err.contains("is a partial snapshot missing bytes"), "{err}");
        };
        refused(push("short", &snap, Some(&reads[1..])));
        refused(push_ext4_diff_partial(
            &rg,
            "build-cache",
            "orphan",
            &snap,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &dirty,
            &holes,
            &[],
            &reads,
        ));
        let err = ensure_readable(Some(&reads), u64::MAX, 2, &snap).unwrap_err();
        assert!(err.to_string().contains("past the largest offset"), "{err}");
        assert_eq!(diff_push_reads(&[], &dirty, &holes).unwrap(), None);

        // The same through an empty overlay on the stage image, as a checkpoint sees a stage
        // restored from the cache: the partial snapshot holds only metadata, and every read
        // resolves through the backing file it names.
        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &image).unwrap();
        let osnap = dir.join("ovl-snap.qcow2");
        assert_eq!(
            crate::qcow2::copy_sparse(&overlay, &osnap, &reads).unwrap(),
            crate::qcow2::SnapshotCopy::Sparse
        );
        let (backed, _, _) = push("backed", &osnap, Some(&reads)).unwrap();
        assert_eq!(digests(&backed), digests(&whole));

        // Placement requires numeric offsets and lengths whose sum fits in a u64.
        let mut bad = parent_layers[0].clone();
        bad.annotations.as_mut().unwrap().remove(ANN_OFFSET);
        assert!(diff_push_reads(&[bad], &dirty, &holes).is_err());
        let mut bad = parent_layers[0].clone();
        let ann = bad.annotations.as_mut().unwrap();
        ann.insert(ANN_OFFSET.to_string(), u64::MAX.to_string());
        ann.insert(ANN_LENGTH.to_string(), "2".to_string());
        assert!(diff_push_reads(&[bad], &dirty, &holes).is_err());
    }

    /// Compare the overlap lookup with a linear scan. Include empty chunks and empty
    /// ranges even though the qcow2 walk never emits empty ranges.
    #[test]
    fn chunk_regenerates_when_it_overlaps_a_touched_range() {
        fn brute(offset: u64, length: u64, dirty: &[(u64, u64)], holes: &[(u64, u64)]) -> bool {
            dirty
                .iter()
                .chain(holes)
                .any(|&(s, l)| offset < s + l && s < offset + length)
        }
        // Merge overlaps and absorb the empty range at 12. Keep the boundary at 35
        // and the empty range at the end (40).
        assert_eq!(
            touched_ranges(&[(10, 5), (12, 0), (30, 5)], &[(14, 6), (35, 5), (40, 0)]),
            vec![(10, 10), (30, 5), (35, 5), (40, 0)]
        );
        assert!(!chunk_regenerates(0, 100, &touched_ranges(&[], &[])));
        // Overflowing chunk and range ends saturate at `u64::MAX`.
        let top = touched_ranges(&[(u64::MAX - 4, 10)], &[]);
        assert_eq!(top, vec![(u64::MAX - 4, 4)]);
        assert!(chunk_regenerates(u64::MAX - 2, 10, &top));
        assert!(!chunk_regenerates(0, u64::MAX - 4, &top));
        let dirty = [(10, 5), (40, 0)];
        let holes = [(15, 5), (100, 10)];
        let touched = touched_ranges(&dirty, &holes);
        for (offset, length, want) in [
            (0, 10, false),
            (0, 11, true),
            (19, 1, true),
            (20, 20, false),
            (20, 21, true), // strictly contains the empty range at 40
            (40, 5, false), // an empty range at a chunk's start
            (15, 0, false), // an empty chunk where two ranges touch
            (12, 0, true),  // an empty chunk inside a range
            (105, 0, true),
            (110, 100, false),
        ] {
            assert_eq!(
                chunk_regenerates(offset, length, &touched),
                want,
                "{offset}+{length}"
            );
            assert_eq!(
                brute(offset, length, &dirty, &holes),
                want,
                "{offset}+{length}"
            );
        }

        // Check small random range sets and chunks, including empty ones, against the scan.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        for _ in 0..2000 {
            let ranges = |next: &mut dyn FnMut(u64) -> u64| {
                (0..next(5))
                    .map(|_| (next(40), next(8)))
                    .collect::<Vec<_>>()
            };
            let dirty = ranges(&mut next);
            let holes = ranges(&mut next);
            let touched = touched_ranges(&dirty, &holes);
            for _ in 0..20 {
                let (offset, length) = (next(48), next(10));
                assert_eq!(
                    chunk_regenerates(offset, length, &touched),
                    brute(offset, length, &dirty, &holes),
                    "{offset}+{length} over {dirty:?} {holes:?}"
                );
            }
        }
    }

    #[test]
    fn coalesce_extents_merges_overlapping_and_touching_ranges() {
        assert_eq!(
            coalesce_extents(vec![(30, 5), (0, 10), (10, 5), (32, 1)]),
            vec![(0, 15), (30, 5)]
        );
    }

    /// Compare with a full scan of `b` for each sorted range in `a`, including overlapping
    /// and empty ranges.
    #[test]
    fn subtract_extents_matches_a_scan_per_range() {
        fn scan(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
            let mut out = Vec::new();
            for &(s, l) in a {
                let (mut cur, end) = (s, s + l);
                for &(bs, bl) in b {
                    if bs + bl <= cur || bs >= end {
                        continue;
                    }
                    if bs > cur {
                        out.push((cur, bs - cur));
                    }
                    cur = cur.max(bs + bl);
                }
                if cur < end {
                    out.push((cur, end - cur));
                }
            }
            out
        }
        let a = [(0, 10), (20, 10), (50, 30)];
        let b = [(5, 20), (55, 5), (70, 5)];
        assert_eq!(
            subtract_extents(&a, &b),
            vec![(0, 5), (25, 5), (50, 5), (60, 10), (75, 5)]
        );
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        for _ in 0..5000 {
            let mut a: Vec<(u64, u64)> = (0..next(5)).map(|_| (next(60), next(12))).collect();
            let mut b: Vec<(u64, u64)> = (0..next(6)).map(|_| (next(60), next(12))).collect();
            a.sort_unstable();
            b.sort_unstable();
            assert_eq!(subtract_extents(&a, &b), scan(&a, &b), "{a:?} - {b:?}");
        }
    }

    /// Regression test for the tag-clobber bug `MicroVm::parent_for_push` used to be
    /// exposed to: resolving a diff push's parent chunks by the mutable cache-key tag
    /// silently follows whatever a concurrent build of the same instruction most recently
    /// pushed under that tag — exactly the corruption this commit's fix (pin the parent by
    /// its immutable manifest digest, never the tag) defends against. A digest-pinned
    /// fetch must keep resolving to the original bundle no matter what the tag now points
    /// at; a tag-based fetch does not have that property, which is the whole reason the
    /// fix exists.
    #[test]
    fn fetch_chunks_by_digest_ignores_a_concurrent_tag_overwrite() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-tagrace-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        // Build A pushes under "shared-tag" and pins its own digest — standing in for
        // `MicroVm` seeding `parent_digest` from its own push.
        let a = dir.join("a.ext4");
        std::fs::write(&a, pseudo_random(1 << 20, 0xAAAA)).unwrap();
        let digest_a = push_ext4(&rg, "build-cache", "shared-tag", &a, "generic-disk").unwrap();
        let (chunks_a, _) = fetch_chunks(&rg, "build-cache", "shared-tag")
            .unwrap()
            .unwrap();

        // A concurrent build of the SAME instruction pushes byte-different content under
        // that same tag — the clobber this fix defends against.
        let b = dir.join("b.ext4");
        std::fs::write(&b, pseudo_random(1 << 20, 0xBBBB)).unwrap();
        let digest_b = push_ext4(&rg, "build-cache", "shared-tag", &b, "generic-disk").unwrap();
        assert_ne!(digest_a, digest_b, "test setup: the two pushes must differ");

        // Resolving by the now-clobbered tag follows the overwrite: this is exactly the
        // wrong-parent hazard a `parent_key`-based lookup used to risk.
        let digest_of = |chunks: &[oci_client::manifest::OciDescriptor]| -> Vec<String> {
            chunks.iter().map(|l| l.digest.clone()).collect()
        };
        let (chunks_tag_now, _) = fetch_chunks(&rg, "build-cache", "shared-tag")
            .unwrap()
            .unwrap();
        let (chunks_b, _) = fetch_chunks(&rg, "build-cache", &digest_b)
            .unwrap()
            .unwrap();
        assert_eq!(
            digest_of(&chunks_tag_now),
            digest_of(&chunks_b),
            "the tag must now resolve to build B's chunks, not build A's"
        );

        // But resolving by A's pinned digest still returns exactly A's own chunks,
        // unaffected by the concurrent overwrite of the tag — the property the fix relies on.
        let (chunks_pinned, _) = fetch_chunks(&rg, "build-cache", &digest_a)
            .unwrap()
            .unwrap();
        assert_eq!(
            digest_of(&chunks_pinned),
            digest_of(&chunks_a),
            "a pinned digest must not follow a concurrent tag clobber"
        );
    }

    /// A bundle push through the PUBLIC dispatch (`push` with a store-path repo — the
    /// fixed path) lands in the local store: kernel/initrd ride along as non-chunk
    /// layers, the config records the extras (`has_kernel`/`has_initrd`/`run_config`,
    /// `chunk_count` = chunk layers only), and the ext4 pull path skips the extras and
    /// reassembles byte-exactly.
    #[test]
    fn local_bundle_push_records_extras_and_still_pulls() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-bundle-{}", std::process::id()));
        let rg = local_registry(&root);
        let cfg = crate::config::Config {
            registry: Some(local_registry(&root)),
            ..Default::default()
        };
        let dir = root.join("bundle");
        std::fs::create_dir_all(&dir).unwrap();
        let ext4 = dir.join("runner.ext4");
        std::fs::write(&ext4, pseudo_random(4 << 20, 0xfeed)).unwrap();
        std::fs::write(dir.join("vmlinuz"), b"kernel-bytes").unwrap();
        std::fs::write(dir.join("initrd.img"), b"initrd-bytes").unwrap();
        std::fs::write(dir.join("boot.kind"), "generic-disk").unwrap();
        let rc = vk_core::runcfg::RunConfig {
            user: "app".into(),
            ..Default::default()
        };
        std::fs::write(
            dir.join("runner.ext4.json"),
            serde_json::to_vec(&rc).unwrap(),
        )
        .unwrap();

        let digest = push(&cfg, &dir, "img:v1").unwrap();
        assert!(digest.starts_with("sha256:"));
        assert!(exists(&rg, "img", "v1"));

        let store = vk_registry::Store::new(rg.local_root().unwrap()).unwrap();
        let (_digest, bytes, _ctype) = store.get_manifest("img", "v1").unwrap().unwrap();
        let manifest: OciImageManifest = serde_json::from_slice(&bytes).unwrap();
        let config = store
            .get_blob(manifest.config.digest.trim_start_matches("sha256:"))
            .unwrap()
            .unwrap();
        let config: BundleConfig = serde_json::from_slice(&config).unwrap();
        assert!(config.has_kernel && config.has_initrd);
        assert_eq!(config.run_config, Some(rc));
        assert_eq!(config.total_size, 4 << 20);
        let chunks = chunk_layers(manifest.layers.clone()).unwrap().len();
        assert_eq!(
            config.chunk_count, chunks,
            "kernel/initrd are not chunk layers"
        );
        assert_eq!(manifest.layers.len(), chunks + 2);

        // the bundle's kernel/initrd layers must be skipped by the ext4 pull
        let dest = root.join("out.ext4");
        assert!(
            try_pull_ext4(&rg, "img", "v1", &dest, "img")
                .unwrap()
                .is_some()
        );
        assert_eq!(std::fs::read(&dest).unwrap(), std::fs::read(&ext4).unwrap());
    }

    /// A hole (a discarded/trimmed region) must clear the parent's bytes there, not reuse
    /// them: even though the overlay still reads the base's data through its backing and the
    /// region is not dirty, passing it as a hole drops the covering parent chunks so the
    /// region reassembles as zeros.
    #[test]
    fn local_diff_push_holes_clear_parent_bytes() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-holes-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        // dense 16 MiB base, pushed as the parent.
        let base = dir.join("base.ext4");
        std::fs::write(&base, pseudo_random(16 << 20, 0x51de)).unwrap();
        push_ext4(&rg, "hc", "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&rg, "hc", "parent").unwrap().unwrap();

        // an untouched overlay (reads base's bytes through its backing) with no dirty writes,
        // but one 64 KiB cluster freed at 4 MiB. That cluster lands inside a content-defined
        // parent chunk that also holds live bytes, so the chunk must be regenerated (not
        // dropped) with only the freed cluster zeroed — the whole rest of the image is unchanged.
        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let hole = (4u64 << 20, 64u64 << 10);
        push_ext4_diff(
            &rg,
            "hc",
            "child",
            &overlay,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &[],     // nothing written
            &[hole], // freed since the parent
            &parent_layers,
        )
        .unwrap();

        let dest = dir.join("child.ext4");
        try_pull_ext4(&rg, "hc", "child", &dest, "hc")
            .unwrap()
            .unwrap();
        let child = std::fs::read(&dest).unwrap();
        let mut expected = std::fs::read(&base).unwrap();
        let (hs, hl) = (hole.0 as usize, hole.1 as usize);
        // The base was non-zero there, so zeroing the hole genuinely changes it...
        assert!(expected[hs..hs + hl].iter().any(|&b| b != 0));
        expected[hs..hs + hl].fill(0);
        // ...and the child equals the base with exactly the freed cluster zeroed: a straddling
        // chunk kept its live bytes (dropping it would have zeroed data around the hole too).
        assert_eq!(
            child, expected,
            "a hole must clear only the freed cluster, leaving every live byte intact"
        );
    }

    /// The static push splits one image's clusters into `dirty` data and explicit-zero `holes`.
    /// They are disjoint by construction. Pulling must preserve a dirty range while clearing an
    /// adjacent hole, even when both share one content-defined parent chunk.
    #[test]
    fn local_diff_push_splits_one_image_into_dirty_and_holes() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-split-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        let base = dir.join("base.ext4");
        std::fs::write(&base, pseudo_random(16 << 20, 0x7a1e)).unwrap();
        push_ext4(&rg, "sp", "parent", &base, "generic-disk").unwrap();
        let (parent_layers, total) = fetch_chunks(&rg, "sp", "parent").unwrap().unwrap();

        // The overlay reads the base through its backing everywhere, so the pushed bytes are
        // the base's — what matters is that the hole is cleared and the dirty range is not.
        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let dirty = (2u64 << 20, 64u64 << 10);
        let hole = ((2u64 << 20) + (64 << 10), 64u64 << 10);
        push_ext4_diff(
            &rg,
            "sp",
            "child",
            &overlay,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &[dirty],
            &[hole],
            &parent_layers,
        )
        .unwrap();

        let dest = dir.join("child.ext4");
        try_pull_ext4(&rg, "sp", "child", &dest, "sp")
            .unwrap()
            .unwrap();
        let child = std::fs::read(&dest).unwrap();
        let mut expected = std::fs::read(&base).unwrap();
        let (hs, hl) = (hole.0 as usize, hole.1 as usize);
        assert!(expected[hs..hs + hl].iter().any(|&b| b != 0));
        expected[hs..hs + hl].fill(0);
        assert_eq!(
            child, expected,
            "the hole must clear only its own range, leaving the adjacent dirty range intact"
        );
    }

    /// With no reusable parent manifest, a diff push must become a full qcow2-chain
    /// re-chunk. A dirty-only fallback would publish a partial image: the first
    /// FROM-scratch COPY/RUN would omit untouched ext4 metadata from its backing image.
    #[test]
    fn local_diff_push_without_parent_rechunks_full_chain() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-noparent-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        let total = 8u64 << 20;
        let base = dir.join("base.ext4");
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::File::create(&base).unwrap();
            f.set_len(total).unwrap();
            f.write_all_at(&pseudo_random(128 << 10, 0x1111), 0)
                .unwrap();
            f.write_all_at(&pseudo_random(128 << 10, 0x2222), 4 << 20)
                .unwrap();
        }

        let overlay = dir.join("ovl.qcow2");
        crate::qcow2::create_overlay(&overlay, &base).unwrap();
        let (layers, size, _digest) = push_ext4_diff(
            &rg,
            "build-cache",
            "child",
            &overlay,
            &ChunkDirs::default(),
            "generic-disk",
            total,
            &[(0, 64 << 10)], // must not limit the no-parent fallback
            &[],              // no holes
            &[],              // no parent
        )
        .unwrap();
        assert_eq!(size, total);
        assert!(
            layers.iter().any(|l| {
                chunk_placement(l)
                    .map(|(off, _)| off >= 4 << 20)
                    .unwrap_or(false)
            }),
            "the no-parent fallback must include backing data outside dirty ranges"
        );

        let dest = dir.join("child.ext4");
        assert!(
            try_pull_ext4(&rg, "build-cache", "child", &dest, "build-cache")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            std::fs::read(&base).unwrap(),
            "a no-parent diff push must publish the full chain, not only dirty clusters"
        );
    }

    /// Concurrent local-backend pushes and pulls against one store: several threads
    /// push the SAME image under distinct tags (every chunk blob collides), while
    /// puller threads grab each tag as soon as `exists` reports it. The write
    /// ordering (chunks → config → manifest → tag) means a visible tag is always
    /// fully materialized: every pull must succeed byte-exactly, mid-push or not.
    #[test]
    fn local_concurrent_push_pull_is_consistent() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-conc-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.ext4");
        std::fs::write(&src, pseudo_random(6 << 20, 0xfeed)).unwrap();
        let want = std::fs::read(&src).unwrap();

        const PUSHERS: usize = 4;
        std::thread::scope(|s| {
            for t in 0..PUSHERS {
                let (rg, src) = (&rg, &src);
                s.spawn(move || {
                    push_ext4(rg, "build-cache", &format!("conc{t}"), src, "generic-disk").unwrap();
                });
            }
            for t in 0..PUSHERS {
                let (rg, dir, want) = (&rg, &dir, &want);
                s.spawn(move || {
                    let tag = format!("conc{t}");
                    // poll until the pusher publishes the tag, then pull immediately
                    // (racing the other pushers' blob/tag writes). Bounded so a dead
                    // pusher fails the test instead of hanging it.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                    while !exists(rg, "build-cache", &tag) {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "tag {tag} never appeared"
                        );
                        std::thread::yield_now();
                    }
                    let dest = dir.join(format!("pull{t}.ext4"));
                    assert!(
                        try_pull_ext4(rg, "build-cache", &tag, &dest, "build-cache")
                            .unwrap()
                            .is_some()
                    );
                    assert_eq!(
                        &std::fs::read(&dest).unwrap(),
                        want,
                        "a visible tag must pull back byte-exact"
                    );
                });
            }
        });
    }

    /// Concurrent DIFF-pushes and pulls against one store, with heterogeneous content that
    /// forces chunk sharing — the pattern a parallel multi-stage build hits: many stages
    /// forked from a common base, each diff-pushed and pulled while siblings race the same
    /// content-addressed blobs. Each image shares a prefix (chunks that dedup to the same
    /// blobs, so pushers collide on those same blob writes) and carries a distinct suffix
    /// (distinct blobs). A child is a diff over its base that reuses every parent chunk, so
    /// it must reconstruct the base exactly. Asserts the store stays consistent under the
    /// colliding writes — no torn or lost blob, every visible tag fully materialized — and
    /// that every pull comes back byte-exact.
    #[test]
    fn local_concurrent_diff_push_pull_is_byte_exact() {
        let root =
            crate::testtmp::Scratch::path(format!("vk-localreg-diffconc-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        const N: usize = 8;
        // shared 4 MiB prefix (identical chunks across all images) + a distinct 2 MiB suffix.
        let prefix = pseudo_random(4 << 20, 0x5eed);
        let bases: Vec<(std::path::PathBuf, Vec<u8>)> = (0..N)
            .map(|t| {
                let mut bytes = prefix.clone();
                bytes.extend_from_slice(&pseudo_random(2 << 20, 0x100 + t as u64));
                let p = dir.join(format!("base{t}.ext4"));
                std::fs::write(&p, &bytes).unwrap();
                (p, bytes)
            })
            .collect();

        std::thread::scope(|s| {
            // Pushers: publish each base, then diff-push an (empty) overlay child that reuses
            // all of its parent's chunks — so the child reconstructs the base verbatim.
            for (t, (base, _)) in bases.iter().enumerate() {
                let (rg, dir) = (&rg, &dir);
                s.spawn(move || {
                    push_ext4(rg, "dc", &format!("base{t}"), base, "generic-disk").unwrap();
                    let (parent, total) = fetch_chunks(rg, "dc", &format!("base{t}"))
                        .unwrap()
                        .unwrap();
                    let ovl = dir.join(format!("child{t}.qcow2"));
                    crate::qcow2::create_overlay(&ovl, base).unwrap();
                    let (layers, size, _d) = push_ext4_diff(
                        rg,
                        "dc",
                        &format!("child{t}"),
                        &ovl,
                        &ChunkDirs::default(),
                        "generic-disk",
                        total,
                        &[], // untouched overlay: no dirty chunks, reuse the whole parent
                        &[], // no holes
                        &parent,
                    )
                    .unwrap();
                    assert_eq!(size, total);
                    assert!(
                        layers
                            .iter()
                            .all(|l| parent.iter().any(|p| p.digest == l.digest)),
                        "child{t}: a clean diff must reuse only parent chunks"
                    );
                });
            }
            // Pullers: grab each base and its child as they appear, asserting byte-exactness.
            for (t, (_, want)) in bases.iter().enumerate() {
                let (rg, dir) = (&rg, &dir);
                s.spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
                    for tag in [format!("base{t}"), format!("child{t}")] {
                        while !exists(rg, "dc", &tag) {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "tag {tag} never appeared"
                            );
                            std::thread::yield_now();
                        }
                        let dest = dir.join(format!("pull-{tag}.ext4"));
                        assert!(
                            try_pull_ext4(rg, "dc", &tag, &dest, "dc")
                                .unwrap()
                                .is_some()
                        );
                        assert_eq!(
                            &std::fs::read(&dest).unwrap(),
                            want,
                            "{tag} must pull back byte-exact under concurrent diff-pushes"
                        );
                    }
                });
            }
        });
    }

    /// `vk registry gc` over a local-backend store: after one image's tag expires,
    /// gc sweeps its manifest/config/chunks but keeps the other image fully
    /// pullable — the mark phase walking the REAL manifests the backend writes.
    /// (The gc semantics themselves are covered in regserve tests; this guards the
    /// registry↔store manifest contract.)
    #[test]
    fn local_store_gc_keeps_live_image_pullable() {
        let day = std::time::Duration::from_secs(86_400);
        let root = crate::testtmp::Scratch::path(format!("vk-localreg-gc-{}", std::process::id()));
        let rg = local_registry(&root);
        let dir = root.join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let live_src = dir.join("live.ext4");
        let dead_src = dir.join("dead.ext4");
        std::fs::write(&live_src, pseudo_random(6 << 20, 0xaaaa)).unwrap();
        std::fs::write(&dead_src, pseudo_random(6 << 20, 0xbbbb)).unwrap();
        push_ext4(&rg, "build-cache", "live", &live_src, "generic-disk").unwrap();
        push_ext4(&rg, "build-cache", "dead", &dead_src, "generic-disk").unwrap();

        // age the whole store past retention, then refresh only the live tag
        // (`exists` resolves it, which bumps its mtime — the retention record).
        let old = std::time::SystemTime::now() - day * 100;
        let mut stack = vec![root.join("blobs"), root.join("repos")];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    std::fs::File::open(&p).unwrap().set_modified(old).unwrap();
                }
            }
        }
        assert!(exists(&rg, "build-cache", "live"));

        let store = vk_registry::Store::new(root.to_path_buf()).unwrap();
        let report = store.gc(day * 30, day, false).unwrap();
        assert_eq!(report.tags_dropped, 1);
        assert!(
            report.blobs_dropped > 0,
            "the dead image's chunks must free"
        );

        assert!(!exists(&rg, "build-cache", "dead"));
        let dest = dir.join("live-after-gc.ext4");
        assert!(
            try_pull_ext4(&rg, "build-cache", "live", &dest, "build-cache")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            std::fs::read(&live_src).unwrap(),
            "a gc must never break a live image"
        );
    }

    /// The production streaming path round-trips through the REAL sparse reassembly:
    /// StreamCDC + per-chunk zstd on push, then `set_len` + `write_chunk_sparse` on
    /// pull. A buffer with a large zero region comes back byte-identical AND stays
    /// sparse on disk — the all-zero chunks are skipped so their holes survive, i.e.
    /// the cached ext4 is never densified.
    #[test]
    fn stream_roundtrip_is_sparse() {
        // 16 MiB data | 32 MiB zeros | 16 MiB data
        let mut data = pseudo_random(16 << 20, 0xc0ffee);
        data.resize(data.len() + (32 << 20), 0);
        data.extend(pseudo_random(16 << 20, 0xbeef));
        let total = data.len() as u64;

        let path = crate::testtmp::root().join(format!(
            "virtkit-registry-roundtrip-{}.ext4",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        out.set_len(total).unwrap();
        let mut count = 0;
        for chunk in
            fastcdc::v2020::StreamCDC::new(std::io::Cursor::new(&data), CDC_MIN, CDC_AVG, CDC_MAX)
        {
            let chunk = chunk.unwrap();
            count += 1;
            let comp = zstd_chunk_frame(&chunk.data).unwrap();
            let back = zstd::decode_all(&comp[..]).unwrap();
            write_chunk_sparse(&out, chunk.offset, &back).unwrap();
        }
        drop(out);
        assert!(count > 1, "should split into several chunks");

        // content round-trips exactly
        assert_eq!(
            std::fs::read(&path).unwrap(),
            data,
            "reassembly must match input"
        );

        // the 32 MiB zero region stayed a hole: allocated blocks are well below total.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let on_disk = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                on_disk + (8 << 20) < total,
                "expected a preserved hole: {on_disk} bytes on disk vs {total} logical"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// A single-byte change re-chunks only locally: most chunk digests stay the
    /// same, which is what makes the dedup worthwhile.
    #[test]
    fn local_edit_preserves_most_chunks() {
        let mut data = pseudo_random(64 << 20, 0x1234);
        let before = chunk_digests(&data);
        assert!(before.len() > 4, "need several chunks to test locality");
        // flip a byte deep in the middle.
        data[32 << 20] ^= 0xff;
        let after = chunk_digests(&data);
        let unchanged = before.iter().filter(|d| after.contains(d)).count();
        // a local edit should leave the vast majority of chunk digests intact.
        assert!(
            unchanged * 2 > before.len(),
            "expected most of {} chunks unchanged, only {unchanged} were",
            before.len()
        );
    }

    /// `reassemble_parallel` fills disjoint chunk slots concurrently and comes back
    /// byte-for-byte identical to the source; a failing placer surfaces as the Err.
    #[test]
    fn reassemble_parallel_is_byte_exact_and_propagates_errors() {
        use std::collections::HashMap;

        // Tile a buffer into fixed 64 KiB chunks at contiguous, disjoint offsets.
        let data = pseudo_random(4 << 20, 0xfeed);
        let chunk = 64 << 10;
        let mut layers = Vec::new();
        let mut raw_by_digest: HashMap<String, Vec<u8>> = HashMap::new();
        for (i, slice) in data.chunks(chunk).enumerate() {
            let digest = format!("sha256:{i:064x}");
            raw_by_digest.insert(digest.clone(), slice.to_vec());
            layers.push(chunk_descriptor(
                "application/octet-stream",
                &digest,
                slice.len() as i64,
                (i * chunk) as u64,
                slice.len() as u64,
            ));
        }
        assert!(
            layers.len() > 4,
            "need several chunks to exercise the workers"
        );

        let path = crate::testtmp::root().join(format!(
            "virtkit-reassemble-parallel-{}.ext4",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        out.set_len(data.len() as u64).unwrap();

        reassemble_parallel(&layers, |layer| {
            let (offset, _len) = chunk_placement(layer)?;
            write_chunk_sparse(&out, offset, &raw_by_digest[&layer.digest])?;
            Ok(())
        })
        .unwrap();
        drop(out);

        assert_eq!(
            std::fs::read(&path).unwrap(),
            data,
            "parallel reassembly must match the input byte-for-byte"
        );
        let _ = std::fs::remove_file(&path);

        // A failing placer surfaces as the returned Err (the first error wins).
        let err = reassemble_parallel(&layers, |layer| anyhow::bail!("boom at {}", layer.digest))
            .unwrap_err();
        assert!(
            err.to_string().contains("boom at"),
            "expected the worker error to propagate, got: {err}"
        );
    }
}
