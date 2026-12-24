//! Install media: ISOs pinned by digest, taken from the build context or the registry.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::hex;
use crate::bundle::cache::{has, windows_registry};

/// The directory of the digest stamps ([`Pinned::verify`]) in the cache of media.
const VERIFIED: &str = "verified";

/// A file named with the digest it must have: `<path>@sha256:<hex>`.
#[derive(Debug, Clone, PartialEq)]
pub struct Pinned {
    pub path: PathBuf,
    pub sha256: String,
}

impl Pinned {
    /// `spec` with its path resolved against `context`.
    pub(crate) fn parse(spec: &str, context: &Path) -> Result<Pinned> {
        let Some((path, digest)) = spec.rsplit_once("@sha256:") else {
            bail!("{spec}: expected <path>@sha256:<hex digest>");
        };
        let sha256 = digest.to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("{spec}: the sha256 digest must be 64 hex digits");
        }
        if path.contains("://") {
            bail!("{spec}: give a local path; downloading the ISO is not supported yet");
        }
        Ok(Pinned {
            path: context.join(path),
            sha256,
        })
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
            eprintln!("virtkit: winiso: checking {}", self.path.display());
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

    /// Use the medium at the Dockerfile's path, or fetch it once by digest from `registry`
    /// into `cache` ([`crate::files`]); a required fetch reports why no registry is available.
    /// Preserve its file name: the install script uses it. With `approved`, only those digests
    /// are taken from outside the build context ([`Pinned::check_approved`]).
    pub(crate) fn local_or_fetched(
        &self,
        cache: &Path,
        registry: Result<&crate::config::Registry, &str>,
        approved: Option<&[String]>,
    ) -> Result<Pinned> {
        if self.path.exists() {
            return Ok(self.clone());
        }
        self.check_approved(approved)?;
        let name = self
            .path
            .file_name()
            .with_context(|| format!("{}: no file name", self.path.display()))?;
        let dir = cache.join("iso").join(&self.sha256);
        let local = Pinned {
            path: dir.join(name),
            sha256: self.sha256.clone(),
        };
        if has(&dir, name)? {
            return Ok(local);
        }
        // The same bytes, fetched under another name: linked rather than fetched again. Only
        // a fetch, which checks the digest, publishes a file there; its staging files are
        // dotfiles. One that has another digest all the same, or a link that fails (another
        // filesystem, or a concurrent build's link already there), falls back to a fetch.
        if let Some(path) = crate::bundle::cache::any_file(&dir)? {
            let other = Pinned {
                path,
                sha256: self.sha256.clone(),
            };
            if let Ok(file) = other.open_verified(cache)
                && std::fs::hard_link(&other.path, &local.path).is_ok()
            {
                local.is_still(&file)?;
                // The link changed the inode's ctime: restamp both names.
                let meta = file.metadata()?;
                local.remember(cache, &meta)?;
                other.remember(cache, &meta)?;
                return Ok(local);
            }
        }
        let rg = match registry {
            Ok(rg) => rg,
            Err(why) => bail!("{}: no such file, and {why}", self.path.display()),
        };
        eprintln!(
            "virtkit: winiso: fetching {} from the build cache ({}:{})",
            self.path.display(),
            crate::files::BY_DIGEST,
            self.sha256
        );
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        let Some(file) = crate::files::fetch(rg, &self.sha256, &local.path)
            .with_context(|| self.path.display().to_string())?
        else {
            bail!(
                "{}: no such file, nor in the build cache: put it there with \
                 `vk registry put {}`",
                self.path.display(),
                self.path.display()
            );
        };
        // The fetch checked the digest as the bytes came in.
        local.remember(cache, &file.metadata()?)?;
        Ok(local)
    }

    /// Refuse the medium when `approved` is given and lacks its digest: the registry's file
    /// store holds whatever anyone put there, and a placed job's Dockerfile names the digest.
    pub(crate) fn check_approved(&self, approved: Option<&[String]>) -> Result<()> {
        if approved.is_some_and(|a| !a.contains(&self.sha256)) {
            bail!(
                "{}: not in the build context, and its digest {} is not one this node takes \
                 for a job: list it in [executor] windows_media",
                self.path.display(),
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
/// none. With `approved`, a medium not in the build context must have one of those digests,
/// whether it would be fetched or found in the cache.
#[derive(Clone, Copy)]
pub struct MediaSource<'a> {
    pub dir: &'a Path,
    pub registry: Result<&'a crate::config::Registry, &'a str>,
    pub approved: Option<&'a [String]>,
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
    use super::testutil::{DIGEST, local_registry};
    use super::*;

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
            path: dir.join("context/ws2025.iso"),
            sha256: sha256.clone(),
        };
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(&cache, Err(NO_REGISTRY), None)
                .unwrap_err()
        );
        assert!(err.contains("no build cache registry"), "{err}");

        let local = missing.local_or_fetched(&cache, Ok(&rg), None).unwrap();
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
                .local_or_fetched(&cache, Ok(&rg), None)
                .unwrap()
                .path,
            local.path
        );
        // Nor for the same bytes pinned under another name.
        let renamed = Pinned {
            path: dir.join("context/renamed.iso"),
            sha256: sha256.clone(),
        }
        .local_or_fetched(&cache, Ok(&rg), None)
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
            path: dir.join("context/wrong.iso"),
            sha256: "ef".repeat(32),
        };
        let there = cache.join("iso").join(&wrong.sha256);
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join("other.iso"), b"other bytes").unwrap();
        assert!(
            wrong
                .local_or_fetched(&cache, Err(NO_REGISTRY), None)
                .is_err()
        );
        assert!(!there.join("wrong.iso").exists());
        // A file in its place is used as it is.
        assert_eq!(
            Pinned {
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(&cache, Ok(&rg), None)
            .unwrap()
            .path,
            src
        );

        let absent = Pinned {
            path: dir.join("context/other.iso"),
            sha256: "ab".repeat(32),
        };
        let err = format!(
            "{:#}",
            absent.local_or_fetched(&cache, Ok(&rg), None).unwrap_err()
        );
        assert!(err.contains("vk registry put"), "{err}");

        // With approved digests, another one is not fetched; a file in the context needs none.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(&cache, Ok(&rg), Some(&["cd".repeat(32)]))
                .unwrap_err()
        );
        assert!(err.contains("[executor] windows_media"), "{err}");
        assert_eq!(
            missing
                .local_or_fetched(&cache, Ok(&rg), Some(std::slice::from_ref(&sha256)))
                .unwrap()
                .path,
            local.path
        );
        assert_eq!(
            Pinned {
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(&cache, Err(NO_REGISTRY), Some(&[]))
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
                .local_or_fetched(&dir.join("c1"), Ok(&with_job), Some(&approved))
                .is_err()
        );
        let rg = media_registry(&cfg, Some(&job), true, 1).unwrap().unwrap();
        let local = missing
            .local_or_fetched(&dir.join("c2"), Ok(&rg), Some(&approved))
            .unwrap();
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an approved medium");
        // Reject unapproved digests before contacting the registry.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(&dir.join("c3"), Ok(&rg), Some(&["cd".repeat(32)]))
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
                .local_or_fetched(&dir.join("c4"), Err(&why), Some(&approved))
                .unwrap_err()
        );
        assert!(
            err.contains("no [build] cache_registry") && err.contains("no media token"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
