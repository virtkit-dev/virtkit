//! Install media: ISOs pinned by digest, taken from the build context, the registry or their URL.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::{add, hex, parser};
use crate::bundle::cache::{has, windows_registry};
use crate::winiso::SCHEME;

/// The directory of the digest stamps ([`Pinned::verify`]) in the cache of media.
const VERIFIED: &str = "verified";

/// The name under which the media cache keeps a file whose own name starts with `.`.
const NEUTRAL_NAME: &str = "medium.iso";

/// How a Dockerfile names a file of the job's pipeline: `iso:pipeline/<path>`, without a digest.
const PIPELINE_REF: &str = crate::pipeline::PIPELINE_REF;

/// What [`pin_pipeline`] puts in place of [`PIPELINE_REF`]. A Dockerfile cannot use it: only the
/// node says which digest a pipeline file has.
const PIPELINE_SCHEME: &str = "pipeline://";

/// The path in the job's pipeline of the file `spec` names; `None` for any other medium.
pub fn pipeline_path(spec: &str) -> Option<&str> {
    spec.strip_prefix(PIPELINE_REF)
        .filter(|path| !path.contains("@sha256:"))
}

/// The files of a CI job's pipeline that a build may install from.
#[derive(Clone)]
pub struct PipelineMedia {
    pub space: crate::space::Space,
    /// The sha256 of each file the build installs from, by path, as the node read it with the
    /// job's token ([`crate::bundle::build::pipeline_files`]).
    pub pins: std::collections::BTreeMap<String, String>,
}

/// If `spec` names a file of the job's pipeline, pin it to its digest in `pins`. `pins` is `None`
/// if the build is not a CI job's, or if its Dockerfile names no pipeline file.
pub(crate) fn pin_pipeline(
    spec: &mut String,
    pins: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<()> {
    if spec.starts_with(PIPELINE_SCHEME) {
        bail!(
            "{spec}: to install from a file of the job's pipeline, write {PIPELINE_REF}<path>, \
             without a digest"
        );
    }
    let Some(path) = pipeline_path(spec) else {
        return Ok(());
    };
    let Some(pins) = pins else {
        bail!(
            "{spec} is a file of a CI job's pipeline: only a compose service that such a job \
             builds can install from it. To install from a file of the build context, add its \
             digest: {spec}@sha256:<hex digest>"
        );
    };
    let sha256 = pins.get(path).with_context(|| {
        format!(
            "{spec}: the node has no digest for this file, because the Dockerfile changed while \
             the job was prepared: retry the job"
        )
    })?;
    *spec = format!("{PIPELINE_SCHEME}{path}@sha256:{sha256}");
    Ok(())
}

/// A file pinned by digest as `<path or URL>@sha256:<hex>`, or a pipeline file whose digest the
/// node read ([`pin_pipeline`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Pinned {
    /// Local path, or just the file name for a URL or a pipeline file.
    pub path: PathBuf,
    /// HTTP(S) fallback when the cache and registry cannot supply the file.
    pub url: Option<String>,
    /// The path in the job's pipeline, for a file given as `pipeline/<path>`.
    pub pipeline: Option<String>,
    pub sha256: String,
}

impl Pinned {
    /// `spec` with its path resolved against `context`.
    pub(crate) fn parse(spec: &str, context: &Path) -> Result<Pinned> {
        let shown = shown_spec(spec);
        let Some((path, digest)) = spec.rsplit_once("@sha256:") else {
            bail!("{shown}: expected <path or URL>@sha256:<hex digest>");
        };
        let sha256 = digest.to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("{shown}: the sha256 digest must be 64 hex digits");
        }
        if let Some(path) = path.strip_prefix(PIPELINE_SCHEME) {
            let name = Path::new(path)
                .file_name()
                .with_context(|| format!("{shown}: this path names no file"))?;
            return Ok(Pinned {
                path: name.into(),
                url: None,
                pipeline: Some(path.to_string()),
                sha256,
            });
        }
        let url = parser::is_url(path).then(|| path.to_string());
        let path = match &url {
            Some(url) => match add::url_file_name(url).as_str() {
                "" | "." | ".." | "__unnamed__" => bail!("{shown}: the URL names no file"),
                name => PathBuf::from(name),
            },
            None if path.contains("://") => bail!("{shown}: only http and https are fetched"),
            None => context.join(path),
        };
        Ok(Pinned {
            path,
            url,
            pipeline: None,
            sha256,
        })
    }

    /// Whether the Dockerfile names an existing local file.
    pub(crate) fn is_here(&self) -> bool {
        self.url.is_none() && self.pipeline.is_none() && self.path.exists()
    }

    /// The resolved local path, the URL without credentials ([`add::shown_url`]) or
    /// `pipeline/<path>`.
    fn shown(&self) -> String {
        match (&self.pipeline, &self.url) {
            (Some(path), _) => format!("{PIPELINE_REF}{path}"),
            (None, Some(url)) => add::shown_url(url),
            (None, None) => self.path.display().to_string(),
        }
    }

    /// Check the file's digest, remembering a match (by path, size, mtime, inode and ctime)
    /// under `cache` so an 8 GB ISO is hashed once. What opens it next does so by its path, so
    /// the file checked has to be there still.
    pub(crate) fn verify(&self, cache: &Path) -> Result<()> {
        let file = self.open_verified(cache)?;
        self.is_still(&file)
    }

    /// Verify the open, read-only file so replacing its path cannot redirect the reader.
    pub(crate) fn open_verified(&self, cache: &Path) -> Result<std::fs::File> {
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("reading {}", self.path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("{}", self.path.display()))?;
        if !self.is_verified(cache, &meta)? {
            eprintln!("virtkit: checking {}", self.path.display());
            let got = sha256_of(&mut file, &self.path)?;
            if got != self.sha256 {
                bail!(
                    "{}: sha256 is {got}, the Dockerfile pins {}",
                    self.path.display(),
                    self.sha256
                );
            }
            self.remember(cache, &meta)?;
        }
        Ok(file)
    }

    fn metadata(&self) -> Result<std::fs::Metadata> {
        std::fs::metadata(&self.path).with_context(|| format!("{}", self.path.display()))
    }

    /// The name of the digest stamp for the file's metadata `meta`.
    fn stamp(&self, meta: &std::fs::Metadata) -> String {
        // The inode and change time too: a stamp names this very file, which nothing can
        // replace keeping both, so a stamp for another file at the same path is no stamp.
        hex(&Sha256::digest(
            format!(
                "{}\0{}\0{}\0{}\0{}\0{}",
                self.path.display(),
                meta.len(),
                meta.mtime(),
                meta.ino(),
                meta.ctime(),
                self.sha256
            )
            .as_bytes(),
        ))
    }

    /// Whether the file with the metadata `meta` was found to match its digest before.
    pub(crate) fn is_verified(&self, cache: &Path, meta: &std::fs::Metadata) -> Result<bool> {
        let stamp = crate::bundle::cache::read_record(&cache.join(VERIFIED), &self.stamp(meta))?;
        Ok(stamp.is_some())
    }

    /// Record that the file with the metadata `meta` matches its digest.
    fn remember(&self, cache: &Path, meta: &std::fs::Metadata) -> Result<()> {
        let digest = self.sha256.as_bytes();
        crate::bundle::cache::write_record(&cache.join(VERIFIED), &self.stamp(meta), digest)
    }

    /// That `file` is what the path names.
    fn is_still(&self, file: &std::fs::File) -> Result<()> {
        let (there, meta) = (self.metadata()?, file.metadata()?);
        if (there.dev(), there.ino()) != (meta.dev(), meta.ino()) {
            bail!("{} was replaced meanwhile", self.path.display());
        }
        Ok(())
    }

    /// Prefer the Dockerfile's local file, then the cache `from.dir`. On a miss, fetch a pipeline
    /// file from the job's pipeline. Fetch any other medium once by digest from `from.registry`
    /// ([`crate::files`]), falling back to the URL if `from.downloads` permits. Without a URL,
    /// report why a required registry is unavailable.
    /// Keep the medium's file name, which the install script uses, unless it starts with `.`.
    /// With `from.approved`, take from outside the build context only the media with an approved
    /// digest and the pipeline files whose digest the node read ([`Pinned::check_approved`]).
    pub(crate) fn local_or_fetched(&self, from: MediaSource<'_>) -> Result<Pinned> {
        if self.is_here() {
            return Ok(self.clone());
        }
        self.check_approved(from)?;
        let cache = from.dir;
        let name = self
            .path
            .file_name()
            .with_context(|| format!("{}: no file name", self.path.display()))?;
        // Every job that needs the same digest shares the entry, and keeps its downloads in
        // progress there under names that start with `.`.
        let name = match name.as_encoded_bytes().starts_with(b".") {
            true => NEUTRAL_NAME.as_ref(),
            false => name,
        };
        let dir = cache.join("iso").join(&self.sha256);
        let local = Pinned {
            url: None,
            pipeline: None,
            path: dir.join(name),
            sha256: self.sha256.clone(),
        };
        if local.in_cache(cache, &dir, name)? {
            return Ok(local);
        }
        let download = |download: add::PinnedDownload| -> Result<()> {
            // Another build may have cached it since, under this name or another.
            if !local.in_cache(cache, &dir, name)? {
                eprintln!("virtkit: downloading {}", self.shown());
                if let Some(file) = download.run(&self.sha256, name)? {
                    // The download already verified the digest.
                    local.remember(cache, &file.metadata()?)?;
                }
            }
            Ok(())
        };
        if let Some(path) = &self.pipeline {
            let files = from.pipeline.with_context(|| {
                format!(
                    "{}: this build has no access to a CI job's pipeline",
                    self.shown()
                )
            })?;
            std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
            let file = (&files.space, path.as_str());
            download(add::PinnedDownload::begin_pipeline(
                from.downloads,
                file,
                &self.sha256,
                &dir,
            )?)?;
            return Ok(local);
        }
        let rg = match (from.registry, &self.url) {
            (Ok(rg), _) => Some(rg),
            (Err(_), Some(_)) => None,
            (Err(why), None) => bail!("{}: no such file, and {why}", self.shown()),
        };
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        let fetched = match rg {
            Some(rg) => {
                eprintln!(
                    "virtkit: fetching {} from the build cache ({}:{})",
                    self.shown(),
                    crate::files::BY_DIGEST,
                    self.sha256
                );
                crate::files::fetch(rg, &self.sha256, &local.path).with_context(|| self.shown())
            }
            None => Ok(None),
        };
        let file = match (fetched, &self.url) {
            (Ok(Some(file)), _) => file,
            (missing, Some(url)) => {
                if let Err(e) = missing {
                    eprintln!("virtkit: warning: {e:#}");
                }
                download(add::PinnedDownload::begin(from.downloads, url, &dir)?)?;
                return Ok(local);
            }
            (Err(e), None) => return Err(e),
            (Ok(None), None) => bail!(
                "{}: no such file, nor in the build cache: put it there with \
                 `vk registry put {}`",
                self.shown(),
                self.shown()
            ),
        };
        // The fetch checked the digest as the bytes came in.
        local.remember(cache, &file.metadata()?)?;
        Ok(local)
    }

    /// Look for `name` in cache entry `dir`. Fetches stage under names starting with `.`
    /// and publish only verified files. If the file has another name, verify its digest
    /// and hard-link it as `name`. A digest mismatch or lack of hard links forces a fetch.
    fn in_cache(&self, cache: &Path, dir: &Path, name: &std::ffi::OsStr) -> Result<bool> {
        if has(dir, name)? {
            return Ok(true);
        }
        let Some(path) = crate::bundle::cache::any_file(dir)? else {
            return Ok(false);
        };
        let other = Pinned {
            url: None,
            pipeline: None,
            path,
            sha256: self.sha256.clone(),
        };
        let Ok(file) = other.open_verified(cache) else {
            return Ok(false);
        };
        if std::fs::hard_link(&other.path, &self.path).is_err() {
            // A concurrent build may have put it there.
            return has(dir, name);
        }
        self.is_still(&file)?;
        // Linking changes the inode's ctime, so restamp both names.
        let meta = file.metadata()?;
        self.remember(cache, &meta)?;
        other.remember(cache, &meta)?;
        Ok(true)
    }

    /// Refuse the medium when `from.approved` is given and lacks its digest: the registry's file
    /// store holds whatever anyone put there, and a placed job's Dockerfile names the digest.
    /// A pipeline file needs no approval, as the job could put it in its build context. This
    /// exemption holds only for the digest that the node read for this path with the job's token.
    pub(crate) fn check_approved(&self, from: MediaSource<'_>) -> Result<()> {
        if let (Some(path), Some(files)) = (&self.pipeline, from.pipeline)
            && files.pins.get(path) == Some(&self.sha256)
        {
            return Ok(());
        }
        if from.approved.is_some_and(|a| !a.contains(&self.sha256)) {
            bail!(
                "{}: not in the build context, and its digest {} is not one this node takes \
                 for a job: list it in [executor] windows_media",
                self.shown(),
                self.sha256
            );
        }
        Ok(())
    }

    /// The file itself, past any symlink: the helper VM sees only the directory mounted for it.
    fn real_path(&self) -> Result<PathBuf> {
        std::fs::canonicalize(&self.path).with_context(|| format!("{}", self.path.display()))
    }

    pub(crate) fn file_name(&self) -> Result<String> {
        let path = self.real_path()?;
        path.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .with_context(|| format!("{}: no file name", path.display()))
    }

    pub(crate) fn dir(&self) -> Result<PathBuf> {
        let path = self.real_path()?;
        path.parent()
            .map(Path::to_path_buf)
            .with_context(|| format!("{}: no directory", path.display()))
    }
}

/// Show `[<scheme>:]<path or URL>[@sha256:<hex>]` without URL credentials ([`add::shown_url`]).
/// Show a file pinned by [`pin_pipeline`] as the Dockerfile names it: `pipeline/<path>`.
pub(crate) fn shown_spec(spec: &str) -> String {
    let scheme = [SCHEME, crate::iso::SCHEME]
        .into_iter()
        .find(|s| spec.starts_with(s))
        .unwrap_or_default();
    let medium = &spec[scheme.len()..];
    let (path, pin) = medium.split_at(medium.rfind("@sha256:").unwrap_or(medium.len()));
    if let Some(path) = path.strip_prefix(PIPELINE_SCHEME) {
        return format!("{scheme}{PIPELINE_REF}{path}");
    }
    if !path.contains("://") {
        return spec.to_string();
    }
    format!("{scheme}{}{pin}", add::shown_url(path))
}

/// The sha256 of the file at `path`, in hex, read a piece at a time.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    sha256_of(&mut file, path)
}

/// Hash `file` from its current offset, reporting errors against `path`. Return SHA-256 in hex.
fn sha256_of(file: &mut std::fs::File, path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(hex(&hasher.finalize())),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// Where a build's install media come from: their cache `dir`, its entries keyed by the
/// pinned digests, and the `registry` missing ones are fetched from by digest, or why there is
/// none. If both sources fail, try the Dockerfile's URL. With `approved`, all media outside
/// the build context must match an approved digest, including cached copies; only the files of the
/// job's `pipeline` need no approval.
#[derive(Clone, Copy)]
pub struct MediaSource<'a> {
    pub dir: &'a Path,
    pub registry: Result<&'a crate::config::Registry, &'a str>,
    pub approved: Option<&'a [String]>,
    /// Network policy for media downloads.
    pub downloads: &'a add::Fetch,
    /// The pipeline files that the build installs from; `None` if it uses none.
    pub pipeline: Option<&'a PipelineMedia>,
}

/// Why a build outside a placed job has no registry to fetch media from.
pub const NO_REGISTRY: &str = "no build cache registry to fetch it from";

/// Resolve the registry for fetching Windows media by digest at `now`, or explain its absence:
/// - the node's remote `[build] cache_registry` takes precedence for every job;
/// - otherwise, `approved` jobs (placed jobs on nodes caching by scope) use the root of
///   `[registry]` with the hub's media token. The file store holds arbitrary uploads, so the
///   node accepts only `[executor] windows_media`'s digests. The ordinary job token is not
///   used for these fetches because its guest's proxy lends it.
///
/// The outer error reports invalid node configuration, independent of the job.
pub fn media_registry(
    cfg: &crate::config::Config,
    registry: Option<&vk_hub_proto::dispatch::JobRegistry>,
    approved: bool,
    now: u64,
) -> Result<std::result::Result<crate::config::Registry, String>> {
    if let Some(rg) = windows_registry(None, false, &cfg.build)? {
        return Ok(Ok(rg));
    }
    if !approved {
        return Ok(Err(NO_REGISTRY.to_string()));
    }
    let none = |why: &str| Ok(Err(format!("{NO_REGISTRY}: {why}")));
    let Some(media) = registry.and_then(|r| r.media.as_ref()) else {
        return none(
            "this node has no [build] cache_registry, and the hub gave this job no media token \
             (a hub that predates them, a registry it mints no tokens for, or one that has not \
             yet heard this node lists [executor] windows_media)",
        );
    };
    if now >= media.expires_at {
        return none("the job's media token has expired");
    }
    let Some(rg) = cfg.registry.as_ref() else {
        return none("this node has no [registry] to use the hub's media token on");
    };
    match crate::registry::at_path(rg, "", Some(crate::config::JobToken::of_media(media))) {
        Some(rg) => Ok(Ok(rg)),
        None => none("this node's [registry] is not a remote registry"),
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// Disable URL downloads.
    pub static OFFLINE: std::sync::LazyLock<add::Fetch> =
        std::sync::LazyLock::new(add::Fetch::offline);

    /// Media sources that download no URL.
    pub fn media_from<'a>(
        dir: &'a Path,
        registry: Result<&'a crate::config::Registry, &'a str>,
        approved: Option<&'a [String]>,
    ) -> MediaSource<'a> {
        MediaSource {
            dir,
            registry,
            approved,
            downloads: &OFFLINE,
            pipeline: None,
        }
    }

    pub const DIGEST: &str = "7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51";

    /// A registry on a store under `dir`.
    pub fn local_registry(dir: &Path) -> crate::config::Registry {
        crate::config::Registry::for_share(
            dir.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{DIGEST, local_registry, media_from};
    use super::*;
    use crate::winiso::Source;

    #[test]
    fn a_symlinked_iso_is_mounted_from_where_it_lives() {
        let tmp = std::env::temp_dir().join(format!("vk-winiso-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("store")).unwrap();
        std::fs::create_dir_all(tmp.join("ctx")).unwrap();
        std::fs::write(tmp.join("store").join("ws2025.iso"), b"").unwrap();
        std::os::unix::fs::symlink(
            tmp.join("store").join("ws2025.iso"),
            tmp.join("ctx").join("ws.iso"),
        )
        .unwrap();
        let pinned = Pinned::parse(&format!("ws.iso@sha256:{DIGEST}"), &tmp.join("ctx")).unwrap();
        let store = std::fs::canonicalize(tmp.join("store")).unwrap();
        assert_eq!(pinned.dir().unwrap(), store);
        assert_eq!(pinned.file_name().unwrap(), "ws2025.iso");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_medium_with_a_url_is_fetched_from_it_last() {
        let of = |name: &str| Pinned::parse(&format!("{name}@sha256:{DIGEST}"), Path::new("/"));
        let url = "https://example.org/iso/a%20b.iso?x=1";
        let pinned = of(url).unwrap();
        assert_eq!(pinned.path, Path::new("a b.iso"));
        assert!(!pinned.is_here());
        for (name, want) in [
            ("ftp://example.org/a.iso", "only http and https"),
            ("https://example.org/", "names no file"),
            ("https://example.org/a%2F..", "names no file"),
        ] {
            let err = of(name).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
        }
        let dir = std::env::temp_dir().join(format!("vk-iso-url-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fetch = |approved: Option<&[String]>| {
            pinned.local_or_fetched(media_from(&dir, Err(NO_REGISTRY), approved))
        };
        // Offline builds can reuse cached media.
        let err = format!("{:#}", fetch(None).unwrap_err());
        let shown = "https://example.org/iso/a%20b.iso: ";
        assert!(err.contains(shown) && err.contains("no network"), "{err}");
        let err = format!("{:#}", fetch(Some(&[])).unwrap_err());
        assert!(err.contains("not one this node takes"), "{err}");
        std::fs::write(dir.join("iso").join(DIGEST).join("a b.iso"), "").unwrap();
        let local = fetch(None).unwrap();
        assert!(local.url.is_none() && local.path.starts_with(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages_name_a_medium_without_its_urls_credentials() {
        let pin = format!("@sha256:{DIGEST}");
        for (given, want) in [
            (
                "winiso:https://u:pw@h/a.iso?sig=pw",
                "winiso:https://h/a.iso",
            ),
            ("iso:https://pw@h/a.iso", "iso:https://h/a.iso"),
            ("http://h:81/a.iso?a=pw@b", "http://h:81/a.iso"),
            ("ftp://u:pw@h/a.iso", "ftp://h/a.iso"),
            ("winiso:a?b.iso", "winiso:a?b.iso"),
        ] {
            assert_eq!(shown_spec(&format!("{given}{pin}")), format!("{want}{pin}"));
            assert_eq!(shown_spec(given), want);
        }
        // A pipeline file as the Dockerfile names it.
        for path in ["iso/a.iso", "a:b/x?y#z.iso"] {
            let pinned = format!("iso:{PIPELINE_SCHEME}{path}{pin}");
            assert_eq!(shown_spec(&pinned), format!("iso:pipeline/{path}"));
        }
        for spec in [
            "https://u:pw@h/a.iso?sig=pw".to_string(),
            "https://u:pw@h/a.iso?sig=pw@sha256:abc".to_string(),
            format!("https://u:pw@h/?sig=pw{pin}"),
            // Unparsable: port `p`.
            format!("https://u:p/w@h/a.iso{pin}"),
        ] {
            let image = format!("iso:{spec}");
            let flags = [("drivers".to_string(), format!("v.iso{pin}"))];
            for err in [
                Pinned::parse(&spec, Path::new("/")).err(),
                crate::iso::Source::of_stage(&image, &[], None, Path::new("/")).err(),
                Source::of_stage(&format!("win{image}"), &[], Path::new("/")).err(),
                Source::of_stage(&format!("win{image}"), &flags, Path::new("/")).err(),
            ] {
                let err = format!("{:#}", err.unwrap_or_else(|| anyhow::anyhow!("")));
                assert!(!err.contains("pw") && !err.contains("/w"), "{err}");
            }
        }
    }

    #[test]
    fn a_url_is_tried_after_the_registry() {
        let dir = std::env::temp_dir().join(format!("vk-iso-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rg = local_registry(&dir);
        let src = dir.join("src.iso");
        std::fs::write(&src, b"an install medium").unwrap();
        let (sha256, _) =
            crate::files::put(&rg, &src, None, crate::files::PutRetention::Idle).unwrap();
        let of = |sha256: &str| {
            let spec = format!("https://example.org/a.iso@sha256:{sha256}");
            Pinned::parse(&spec, Path::new("/")).unwrap()
        };
        // With URL downloads disabled, only the registry can supply the file.
        let local = of(&sha256)
            .local_or_fetched(media_from(&dir.join("cache"), Ok(&rg), None))
            .unwrap();
        assert_eq!(local.path.file_name().unwrap(), "a.iso");
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an install medium");
        // Both a registry miss and a registry error trigger the URL fallback.
        std::fs::write(dir.join("file"), "").unwrap();
        let broken = local_registry(&dir.join("file"));
        assert!(crate::files::fetch(&broken, DIGEST, &dir.join("none")).is_err());
        for rg in [&rg, &broken] {
            let err = of(DIGEST)
                .local_or_fetched(media_from(&dir.join("cache"), Ok(rg), None))
                .unwrap_err();
            assert!(err.to_string().contains("no network"), "{err:#}");
        }
        let port = add::tests::serve(vec![add::tests::ok(b"downloaded")]);
        let sha256 = hex(&Sha256::digest(b"downloaded"));
        let spec = format!("http://127.0.0.1:{port}/b.iso@sha256:{sha256}");
        let cache = dir.join("cache");
        let local = Pinned::parse(&spec, Path::new("/"))
            .unwrap()
            .local_or_fetched(MediaSource {
                downloads: &add::Fetch::from_loopback().0,
                ..media_from(&cache, Ok(&broken), None)
            })
            .unwrap();
        assert_eq!(std::fs::read(&local.path).unwrap(), b"downloaded");
        assert!(
            local
                .is_verified(&cache, &local.metadata().unwrap())
                .unwrap(),
            "not remembered as verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_medium_cached_under_another_name_during_the_wait_is_not_downloaded() {
        let dir = std::env::temp_dir().join(format!("vk-iso-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sha256 = hex(&Sha256::digest(b"medium"));
        let entry = dir.join("iso").join(&sha256);
        // This server answers nothing.
        let port = add::tests::serve(Vec::new());
        let spec = format!("http://127.0.0.1:{port}/a.iso@sha256:{sha256}");
        let (fetch, hooks) = add::Fetch::from_loopback();
        let other = entry.join("b.iso");
        hooks.once(add::LOCKING, move || std::fs::write(&other, "medium"));
        let local = Pinned::parse(&spec, Path::new("/"))
            .unwrap()
            .local_or_fetched(MediaSource {
                downloads: &fetch,
                ..media_from(&dir, Err(NO_REGISTRY), None)
            })
            .unwrap();
        assert_eq!(local.path, entry.join("a.iso"));
        assert_eq!(std::fs::read(&local.path).unwrap(), b"medium");
        let meta = local.metadata().unwrap();
        assert!(local.is_verified(&dir, &meta).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pinned_file_is_checked_against_its_digest() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"abc").unwrap();
        let good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let pinned = Pinned::parse(&format!("f@sha256:{good}"), &dir).unwrap();
        pinned.verify(&dir.join("cache")).unwrap();
        // The stamp stands in for the next check.
        pinned.verify(&dir.join("cache")).unwrap();
        let bad = Pinned::parse(&format!("f@sha256:{DIGEST}"), &dir).unwrap();
        assert!(bad.verify(&dir.join("cache")).is_err());
        // The file checked is told from one put in its place.
        let file = pinned.open_verified(&dir.join("cache")).unwrap();
        pinned.is_still(&file).unwrap();
        std::fs::write(dir.join("g"), b"abc").unwrap();
        std::fs::rename(dir.join("g"), dir.join("f")).unwrap();
        assert!(pinned.is_still(&file).is_err());
        // A link in place of a stamp says nothing.
        let stamp = bad.stamp(&bad.metadata().unwrap());
        let stamp = dir.join("cache").join(VERIFIED).join(stamp);
        std::os::unix::fs::symlink(dir.join("f"), stamp).unwrap();
        assert!(bad.verify(&dir.join("cache")).is_err());
        assert!(bad.open_verified(&dir.join("cache")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A medium missing from its path is fetched by digest into the cache, once and already
    /// verified; without a registry, or one that lacks it, it is an error naming the fix.
    #[test]
    fn a_missing_medium_is_fetched_by_its_digest() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rg = local_registry(&dir);
        let src = dir.join("ws2025.iso");
        std::fs::write(&src, b"an install medium").unwrap();
        let (sha256, _) =
            crate::files::put(&rg, &src, None, crate::files::PutRetention::Idle).unwrap();
        let cache = dir.join("cache");
        let missing = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/ws2025.iso"),
            sha256: sha256.clone(),
        };
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), None))
                .unwrap_err()
        );
        assert!(err.contains("no build cache registry"), "{err}");

        let local = missing
            .local_or_fetched(media_from(&cache, Ok(&rg), None))
            .unwrap();
        assert_eq!(
            local.path,
            cache.join("iso").join(&sha256).join("ws2025.iso")
        );
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an install medium");
        assert!(
            local
                .is_verified(&cache, &local.metadata().unwrap())
                .unwrap(),
            "not remembered as verified"
        );
        // Fetched once: the registry is not asked again.
        let _ = std::fs::remove_dir_all(dir.join("store"));
        assert_eq!(
            missing
                .local_or_fetched(media_from(&cache, Ok(&rg), None))
                .unwrap()
                .path,
            local.path
        );
        // Nor for the same bytes pinned under another name.
        let renamed = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/renamed.iso"),
            sha256: sha256.clone(),
        }
        .local_or_fetched(media_from(&cache, Ok(&rg), None))
        .unwrap();
        assert_eq!(
            renamed.path,
            cache.join("iso").join(&sha256).join("renamed.iso")
        );
        assert_eq!(std::fs::read(&renamed.path).unwrap(), b"an install medium");
        let meta = renamed.metadata().unwrap();
        assert!(renamed.is_verified(&cache, &meta).unwrap());
        // Other bytes than those of its digest are not taken for them, whatever their directory.
        let wrong = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/wrong.iso"),
            sha256: "ef".repeat(32),
        };
        let there = cache.join("iso").join(&wrong.sha256);
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join("other.iso"), b"other bytes").unwrap();
        assert!(
            wrong
                .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), None))
                .is_err()
        );
        assert!(!there.join("wrong.iso").exists());
        // A file in its place is used as it is.
        assert_eq!(
            Pinned {
                url: None,
                pipeline: None,
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(media_from(&cache, Ok(&rg), None))
            .unwrap()
            .path,
            src
        );

        let absent = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/other.iso"),
            sha256: "ab".repeat(32),
        };
        let err = format!(
            "{:#}",
            absent
                .local_or_fetched(media_from(&cache, Ok(&rg), None))
                .unwrap_err()
        );
        assert!(err.contains("vk registry put"), "{err}");

        // With approved digests, another one is not fetched; a file in the context needs none.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&cache, Ok(&rg), Some(&["cd".repeat(32)])))
                .unwrap_err()
        );
        assert!(err.contains("[executor] windows_media"), "{err}");
        assert_eq!(
            missing
                .local_or_fetched(media_from(
                    &cache,
                    Ok(&rg),
                    Some(std::slice::from_ref(&sha256))
                ))
                .unwrap()
                .path,
            local.path
        );
        assert_eq!(
            Pinned {
                url: None,
                pipeline: None,
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), Some(&[])))
            .unwrap()
            .path,
            src
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a remote `[build] cache_registry`, approved media use the hub's token at the
    /// root of `[registry]`. This registry rejects the ordinary job token; a missing media
    /// token produces a specific fetch error.
    #[test]
    fn a_configless_node_fetches_approved_media_with_the_hubs_token() {
        use vk_hub_proto::dispatch::{JobRegistry, MediaToken};
        let dir = std::env::temp_dir().join(format!("vk-winiso-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("ws2025.iso");
        std::fs::write(&src, b"an approved medium").unwrap();
        let (sha256, _) = crate::files::put(
            &local_registry(&dir),
            &src,
            Some("win-media"),
            crate::files::PutRetention::Idle,
        )
        .unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let auth = vk_registry::auth::Auth::Bearer {
            token: "vkt_media.x".into(),
        };
        let url = crate::registry::testutil::serve_store(store, auth);
        let cfg = crate::config::Config {
            registry: Some(crate::config::Registry::for_share(
                format!("{url}/node"),
                true,
                None,
                String::new(),
                None,
                None,
                None,
            )),
            ..Default::default()
        };
        let job = JobRegistry {
            registry_id: "r".into(),
            token: "vkt_job.x".into(),
            expires_at: u64::MAX,
            grants: Vec::new(),
            cache_repo: None,
            pipeline_prefix: None,
            areas: vec![],
            build_prefix: None,
            media: Some(MediaToken {
                token: "vkt_media.x".into(),
                expires_at: u64::MAX,
            }),
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        };
        let approved = [sha256.clone()];
        let missing = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/ws2025.iso"),
            sha256: sha256.clone(),
        };
        // This registry accepts only the media token.
        let with_job = crate::registry::at_path(
            cfg.registry.as_ref().unwrap(),
            "",
            Some(crate::config::JobToken::of(&job)),
        )
        .unwrap();
        assert!(
            missing
                .local_or_fetched(media_from(&dir.join("c1"), Ok(&with_job), Some(&approved)))
                .is_err()
        );
        let rg = media_registry(&cfg, Some(&job), true, 1).unwrap().unwrap();
        let local = missing
            .local_or_fetched(media_from(&dir.join("c2"), Ok(&rg), Some(&approved)))
            .unwrap();
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an approved medium");
        // Reject unapproved digests before contacting the registry.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(
                    &dir.join("c3"),
                    Ok(&rg),
                    Some(&["cd".repeat(32)])
                ))
                .unwrap_err()
        );
        assert!(err.contains("[executor] windows_media"), "{err}");
        // No media token: the error names what is missing.
        let older = JobRegistry {
            media: None,
            ..job.clone()
        };
        let why = media_registry(&cfg, Some(&older), true, 1)
            .unwrap()
            .unwrap_err();
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&dir.join("c4"), Err(&why), Some(&approved)))
                .unwrap_err()
        );
        assert!(
            err.contains("no [build] cache_registry") && err.contains("no media token"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The files `pins` (path, digest) of a job's pipeline, in a registry that gives `answers`, one
    /// to each request.
    fn pipeline_media(answers: Vec<Vec<u8>>, pins: &[(&str, &str)]) -> PipelineMedia {
        PipelineMedia {
            space: add::tests::space(add::tests::serve(answers)),
            pins: (pins.iter().map(|(p, d)| (p.to_string(), d.to_string()))).collect(),
        }
    }

    /// The file `path` of the job's pipeline, pinned as [`pin_pipeline`] does.
    fn pipeline_pinned(path: &str, sha256: &str) -> Pinned {
        let spec = format!("{PIPELINE_SCHEME}{path}@sha256:{sha256}");
        Pinned::parse(&spec, Path::new("/ctx")).unwrap()
    }

    /// A pipeline file is taken without approval only with the digest that the node read for it.
    /// The same digest needs approval however else a Dockerfile names it.
    #[test]
    fn a_pipeline_file_needs_no_approval_with_the_digest_the_node_read() {
        let dir = crate::testtmp::root().join("winiso-pipeline-approval");
        let sha256 = hex(&Sha256::digest(b"medium"));
        let files = pipeline_media(
            vec![add::tests::pipeline_file(b"medium", true)],
            &[("iso/a.iso", &sha256)],
        );
        let get = |pinned: &Pinned, pipeline| {
            let from = media_from(&dir, Err(NO_REGISTRY), Some(&[]));
            pinned.local_or_fetched(MediaSource { pipeline, ..from })
        };
        let refused = |pinned: &Pinned, pipeline| {
            let err = format!("{:#}", get(pinned, pipeline).unwrap_err());
            assert!(err.contains("[executor] windows_media"), "{err}");
            err
        };
        let pinned = pipeline_pinned("iso/a.iso", &sha256);
        let others = [
            // Another path, or another digest, than the node read.
            pipeline_pinned("iso/b.iso", &sha256),
            pipeline_pinned("iso/a.iso", DIGEST),
            Pinned::parse(&format!("pipeline/iso/a.iso@sha256:{sha256}"), &dir).unwrap(),
            Pinned::parse(
                &format!("https://example.org/a.iso@sha256:{sha256}"),
                &dir.join("ctx"),
            )
            .unwrap(),
        ];
        // Before the file is in the media cache, and once it is there.
        for cached in [false, true] {
            assert!(refused(&pinned, None).starts_with("pipeline/iso/a.iso: "));
            for other in &others {
                refused(other, Some(&files));
            }
            if !cached {
                let local = get(&pinned, Some(&files)).unwrap();
                assert_eq!(local.path, dir.join("iso").join(&sha256).join("a.iso"));
                assert!(local.pipeline.is_none());
                assert_eq!(std::fs::read(&local.path).unwrap(), b"medium");
                let meta = local.metadata().unwrap();
                assert!(local.is_verified(&dir, &meta).unwrap(), "not remembered");
            }
        }
        // The registry answers only once: this copy comes from the cache.
        get(&pinned, Some(&files)).unwrap();
    }

    /// Two jobs whose pipelines hold the same bytes download them once.
    #[test]
    fn a_pipeline_file_cached_during_the_wait_is_not_downloaded() {
        let dir = crate::testtmp::root().join("winiso-pipeline-wait");
        let sha256 = hex(&Sha256::digest(b"medium"));
        let entry = dir.join("iso").join(&sha256);
        // This registry answers nothing.
        let files = pipeline_media(Vec::new(), &[("a.iso", &sha256)]);
        let (fetch, hooks) = add::Fetch::from_loopback();
        let other = entry.join("b.iso");
        hooks.once(add::LOCKING, move || std::fs::write(&other, "medium"));
        let local = pipeline_pinned("a.iso", &sha256)
            .local_or_fetched(MediaSource {
                downloads: &fetch,
                pipeline: Some(&files),
                ..media_from(&dir, Err(NO_REGISTRY), Some(&[]))
            })
            .unwrap();
        assert_eq!(local.path, entry.join("a.iso"));
        assert_eq!(std::fs::read(&local.path).unwrap(), b"medium");
    }

    /// All the jobs of the host share a digest's cache entry. A job that names its medium
    /// `.download`, like the entry's staging directory, must not stop the others from using it.
    #[test]
    fn a_name_starting_with_a_dot_does_not_break_the_cache_entry() {
        let root = crate::testtmp::root().join("winiso-dotfile");
        std::fs::create_dir_all(&root).unwrap();
        let rg = local_registry(&root);
        let src = root.join("src.iso");
        std::fs::write(&src, b"medium").unwrap();
        let (sha256, _) =
            crate::files::put(&rg, &src, None, crate::files::PutRetention::Idle).unwrap();
        let of = |name: &str| {
            Pinned::parse(&format!("{name}@sha256:{sha256}"), &root.join("ctx")).unwrap()
        };
        let loopback = add::Fetch::from_loopback().0;
        let port = add::tests::serve(vec![add::tests::ok(b"medium")]);
        let files = pipeline_media(
            vec![add::tests::pipeline_file(b"medium", true)],
            &[(".download", &sha256)],
        );
        for (case, pinned, registry, linked) in [
            (
                "pipeline",
                pipeline_pinned(".download", &sha256),
                Err(NO_REGISTRY),
                false,
            ),
            ("registry", of(".download"), Ok(&rg), false),
            ("link", of(".download"), Err(NO_REGISTRY), true),
            (
                "url",
                of(&format!("http://127.0.0.1:{port}/.download")),
                Err(NO_REGISTRY),
                false,
            ),
        ] {
            let cache = root.join(case);
            let entry = cache.join("iso").join(&sha256);
            if linked {
                std::fs::create_dir_all(&entry).unwrap();
                std::fs::write(entry.join("first.iso"), b"medium").unwrap();
            }
            let local = pinned
                .local_or_fetched(MediaSource {
                    downloads: &loopback,
                    pipeline: Some(&files),
                    ..media_from(&cache, registry, None)
                })
                .unwrap_or_else(|e| panic!("{case}: {e:#}"));
            assert_eq!(local.path, entry.join(NEUTRAL_NAME), "{case}");
            assert_eq!(std::fs::read(&local.path).unwrap(), b"medium", "{case}");
            assert!(!entry.join(".download").is_file(), "{case}");
            // Another job finds the bytes there, without a registry or a network.
            let other = of("https://example.org/a.iso")
                .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), None))
                .unwrap_or_else(|e| panic!("{case}: {e:#}"));
            assert_eq!(other.path, entry.join("a.iso"), "{case}");
        }
    }
}
