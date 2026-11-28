//! Where a build's instruction cache lives and how it reaches it: the command line first, then
//! `[build]`; a registry server, a store in this filesystem, or nowhere.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::{Build, Registry};

/// CA + HTTP Basic credentials for the build-cache registry (a remote vk-registry), so a
/// TLS-and-auth-gated cache/lock server is reachable. All-empty (the `Default`) = anonymous
/// over the system roots — a loopback or open cache, and the local-store case.
#[derive(Debug, Clone, Default)]
pub struct CacheAuth {
    pub ca_file: Option<PathBuf>,
    pub username: String,
    pub password_file: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    /// The node's own access to the registry its hub names: a cache there with none of the
    /// credentials above is reached with it.
    pub node_access: Option<crate::registry_access::Source>,
}

impl CacheAuth {
    /// The `[build]` cache credentials. They travel with the cache wherever it was resolved
    /// to, including to a registry named by `--cache-registry` instead of the config: a host
    /// configures one cache server, and the flag moves builds between its repos.
    pub fn from_config(b: &Build) -> Self {
        Self {
            ca_file: b.cache_ca_file.clone(),
            username: b.cache_username.clone(),
            password_file: b.cache_password_file.clone(),
            token_file: b.cache_token_file.clone(),
            node_access: b.node_access.clone(),
        }
    }
}

/// Where a build's instruction cache lives and how it authenticates there: the command line
/// first, then `[build]`.
///
/// Resolved once here so every entry point that builds reads the same answer, and the cache
/// one of them warms is the cache the next one restores from.
#[derive(Debug, Clone, Default)]
pub struct CacheOpts {
    pub registry: Option<String>,
    pub insecure: bool,
    pub auth: CacheAuth,
}

impl CacheOpts {
    pub fn resolve(registry: Option<&str>, insecure: bool, b: &Build) -> Self {
        Self {
            registry: registry
                .map(str::to_string)
                .or_else(|| b.cache_registry.clone()),
            insecure: insecure || b.cache_insecure,
            auth: CacheAuth::from_config(b),
        }
    }

    /// The config's own cache, with no command line over it.
    pub fn from_config(b: &Build) -> Self {
        Self::resolve(None, false, b)
    }
}

/// The caller chooses the instruction and base-image cache destination once. Every cache
/// access uses it; no part of the build falls back to `[build] cache_registry` on its own.
#[derive(Debug, Clone)]
pub enum CacheDest {
    /// `--cache-registry` or `[build] cache_registry`, with `[build]`'s credentials: a
    /// registry repo (e.g. a `vk-registry` at `127.0.0.1:5000`), an absolute store directory
    /// path (accessed in-process), or `none` for no cache; no destination is the builtin
    /// local store (`vk_registry::default_root`). Builds outside placed jobs, and every build
    /// of a node that does not cache placed jobs' builds by scope.
    Configured(CacheOpts),
    /// A placed job's build prefix on the node's registry, reached with the job's token:
    /// layers at `<prefix>/build-cache`.
    Scoped(Registry),
    /// No cache.
    Off,
}

impl CacheDest {
    /// The registry or store the build caches in; `None` when it caches nowhere.
    pub fn registry(&self) -> Result<Option<Registry>> {
        match self {
            CacheDest::Configured(cache) => cache_registry(cache),
            CacheDest::Scoped(rg) => Ok(Some(rg.clone())),
            CacheDest::Off => Ok(None),
        }
    }

    /// The configured destination, for a test that knows the build took it.
    #[cfg(any(test, feature = "test-util"))]
    pub fn configured(&self) -> &CacheOpts {
        match self {
            CacheDest::Configured(cache) => cache,
            other => panic!("not the configured cache: {other:?}"),
        }
    }
}

/// The server or on-disk store for cached builds and plain files, with its credentials.
/// `None` when caching is off.
///
/// A cache on the registry the node's hub names, at the same origin, given no credential of
/// its own, is reached with the node's own access there, and trusted with that registry's CA
/// when it names none. A credential the cache names wins, and the cache stays where it was
/// asked to be: nothing here picks one.
pub fn cache_registry(cache: &CacheOpts) -> Result<Option<Registry>> {
    Ok(cache_repo(cache.registry.as_deref())?.map(|repo| {
        let mut rg = Registry::for_share(
            repo,
            cache.insecure,
            cache.auth.ca_file.clone(),
            cache.auth.username.clone(),
            cache.auth.password_file.clone(),
            cache.auth.token_file.clone(),
            None,
        );
        if let Some(access) = &cache.auth.node_access
            && !rg.has_credential()
            && rg
                .base_url()
                .is_some_and(|(origin, _)| origin == access.origin())
        {
            if rg.ca_file.is_none() {
                rg.ca_file = access.ca_file().map(Path::to_path_buf);
            }
            rg.node_access = Some(access.clone());
        }
        rg
    }))
}

/// [`cache_registry`] when other hosts can reach it: a registry server, not an in-process
/// store. What a Windows build shares through.
pub fn shared_cache_registry(cache: &CacheOpts) -> Result<Option<Registry>> {
    Ok(cache_registry(cache)?.filter(|rg| rg.local_root().is_none()))
}

/// Resolve the instruction-cache destination: an explicit registry/store wins; `none`
/// disables; the default is the builtin local store — the same content-addressed root
/// a `vk registry serve` shares, accessed in-process (no server, no port). Only absolute
/// paths and `file://` URLs select the in-process store, everything else is a registry
/// host — so a spelling that names neither is refused rather than read as one of them.
pub fn cache_repo(cache_registry: Option<&str>) -> Result<Option<String>> {
    let repo = match cache_registry {
        Some("none") => None,
        // A hostname can start with neither a dot nor nothing at all, and a `file://` URL
        // that continues with anything but `/` is a path relative to wherever `vk` happens
        // to be running — all three of which Registry::local_root_of would otherwise take
        // for a registry host or for a store at a path nobody named.
        Some(repo)
            if repo.trim().is_empty()
                || repo.starts_with('.')
                || matches!(repo.strip_prefix("file://"), Some(p) if !p.starts_with('/')) =>
        {
            bail!(
                "cache destination {repo:?} names no absolute store path; \
                 an in-process store needs an absolute path (or a file:// URL)"
            )
        }
        Some(repo) => Some(repo.to_string()),
        None => {
            let root =
                vk_registry::default_root().context("resolving the builtin cache store dir")?;
            // The store path is passed as text. Lossy conversion could select a different
            // directory from the one `vk-registry` serves.
            let Some(root) = root.to_str() else {
                bail!(
                    "the builtin cache store {} is not a UTF-8 path: name a store with \
                     `[build] cache_registry`",
                    root.display()
                );
            };
            Some(root.to_string())
        }
    };
    if let Some(dir) = repo.as_deref().and_then(Registry::local_root_of) {
        refuse_shared_store(&dir)?;
    }
    Ok(repo)
}

/// The shared cache store lends whatever it holds to guests by digest: a build cache there
/// would be theirs to read, and its entries collected as tasks'.
fn refuse_shared_store(dir: &Path) -> Result<()> {
    if crate::sharedcache::is_store(dir) {
        bail!(
            "cache destination {} is the shared cache store: a build cache needs a store of \
             its own",
            dir.display()
        );
    }
    Ok(())
}

/// Where the instruction cache keeps what it caches, as [`cache_store`] answers it.
/// `Server` is not a failure: the store is simply on that host, and the one thing the
/// commands that operate on a store must not do is take the builtin one — which the cache
/// never touches — for it.
#[derive(Debug, PartialEq, Eq)]
pub enum CacheStore {
    /// a store in this filesystem
    Dir(PathBuf),
    /// a `vk-registry` repo: its store is on that host
    Server(String),
}

/// The store the instruction cache is configured to use: what `vk registry status`/`gc`
/// operate on, and what `vk paths` reports, when no `--root` names another store. It is
/// [`cache_repo`]'s destination whenever that is a store in this filesystem, and the
/// builtin store when caching is off — the store anything cached before it was turned off
/// is still in.
///
/// `Err` keeps meaning what it means everywhere else: a `cache_registry` that names no
/// store at all, or no place to put the builtin one.
pub fn cache_store(cache_registry: Option<&str>) -> Result<CacheStore> {
    // Reports and GC use the store at its current location.
    let named = match cache_registry {
        None | Some("none") => None,
        named => cache_repo(named)?,
    };
    let Some(repo) = named else {
        let dir =
            vk_registry::located_default_root().context("resolving the builtin cache store dir")?;
        refuse_shared_store(&dir)?;
        return Ok(CacheStore::Dir(dir));
    };
    Ok(match Registry::local_root_of(&repo) {
        Some(dir) => CacheStore::Dir(dir),
        None => CacheStore::Server(repo),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `[build]` section naming a gated remote cache.
    fn gated_cache() -> crate::config::Build {
        crate::config::Build {
            cache_registry: Some("registry.example/cache".into()),
            cache_insecure: true,
            cache_ca_file: Some("/etc/vk/ca.pem".into()),
            cache_username: "ci".into(),
            cache_password_file: Some("/etc/vk/pass".into()),
            cache_token_file: Some("/etc/vk/token".into()),
            ..Default::default()
        }
    }

    #[test]
    fn the_config_names_the_cache_until_the_command_line_overrides_it() {
        let b = gated_cache();

        let c = CacheOpts::resolve(None, false, &b);
        assert_eq!(c.registry.as_deref(), Some("registry.example/cache"));
        assert!(c.insecure);

        // The flag is the last word on where; the credentials follow it there.
        let c = CacheOpts::resolve(Some("/var/cache/vk"), false, &b);
        assert_eq!(c.registry.as_deref(), Some("/var/cache/vk"));
        assert_eq!(c.auth.username, "ci");

        // `--cache-insecure` adds to the config's, and stands alone without it.
        assert!(CacheOpts::resolve(None, true, &Default::default()).insecure);
        assert!(!CacheOpts::resolve(None, false, &Default::default()).insecure);

        // `none` gets no special case here; `cache_repo` reads it as caching off.
        let c = CacheOpts::resolve(Some("none"), false, &b);
        assert_eq!(c.registry.as_deref(), Some("none"));
    }

    #[test]
    fn every_cache_credential_reaches_the_build() {
        // All four move together: a build that authenticates with three of them and drops
        // the fourth fails at the registry, not here.
        let auth = CacheAuth::from_config(&gated_cache());
        assert_eq!(auth.ca_file.as_deref(), Some(Path::new("/etc/vk/ca.pem")));
        assert_eq!(auth.username, "ci");
        assert_eq!(
            auth.password_file.as_deref(),
            Some(Path::new("/etc/vk/pass"))
        );
        assert_eq!(
            auth.token_file.as_deref(),
            Some(Path::new("/etc/vk/token")),
            "the bearer token is the one credential with no Basic fallback"
        );

        // No `[build]` credentials at all is anonymous, which the local store wants.
        let anon = CacheAuth::from_config(&Default::default());
        assert!(
            anon.ca_file.is_none() && anon.password_file.is_none() && anon.token_file.is_none()
        );
        assert_eq!(anon.username, "");
    }

    /// A cache on the registry the node's hub names, at its origin and naming no credential,
    /// is reached with the node's access there and that registry's CA; a credential the cache
    /// names, another origin or plain HTTP gets none of it.
    #[test]
    fn a_cache_on_the_hubs_registry_takes_the_nodes_access() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-cachedest-node-{}", std::process::id()));
        let access = crate::registry_access::testutil::held(&dir, "vkt_node", u64::MAX);
        let ca = dir.join("ca.pem");
        let access = crate::registry_access::Source::new(
            &dir,
            crate::registry_access::testutil::issuer("n1"),
            access.origin().to_string(),
            Some(ca.clone()),
        );
        let cache = |repo: &str, insecure: bool, token_file: Option<PathBuf>| {
            cache_registry(&CacheOpts {
                registry: Some(repo.into()),
                insecure,
                auth: CacheAuth {
                    token_file,
                    node_access: Some(access.clone()),
                    ..CacheAuth::default()
                },
            })
            .unwrap()
            .unwrap()
        };
        let same = cache("reg.example.com/build-cache", false, None);
        assert!(same.node_access.is_some());
        assert_eq!(same.ca_file.as_deref(), Some(ca.as_path()));
        let own = cache("reg.example.com/build-cache", false, Some("/t".into()));
        assert!(own.node_access.is_none());
        assert!(
            cache("cache.corp/build-cache", false, None)
                .node_access
                .is_none()
        );
        assert!(
            cache("reg.example.com/build-cache", true, None)
                .node_access
                .is_none()
        );
    }

    /// A builtin store whose path is not UTF-8 is refused rather than carried on as another
    /// path than the one `vk-registry` resolves, byte for byte.
    #[test]
    fn a_builtin_store_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let homes = vk_testchild::Homes::new("cache-repo-bytes");
        let odd = homes.dir().join(std::ffi::OsStr::from_bytes(b"ca\xffche"));
        // SAFETY: serialized by the Homes guard, which puts XDG_CACHE_HOME back.
        unsafe { std::env::set_var("XDG_CACHE_HOME", &odd) };
        assert_eq!(
            vk_registry::default_root().unwrap(),
            odd.join("virtkit/registry")
        );
        let err = cache_repo(None).unwrap_err();
        assert!(format!("{err:#}").contains("not a UTF-8 path"), "{err:#}");
    }

    #[test]
    fn cache_repo_resolution() {
        let _homes = vk_testchild::Homes::new("cache-repo");
        assert_eq!(cache_repo(Some("none")).unwrap(), None);
        assert_eq!(
            cache_repo(Some("127.0.0.1:5000")).unwrap().as_deref(),
            Some("127.0.0.1:5000")
        );
        // The default must be an absolute path so Registry::local_root treats it
        // as an in-process store rather than a registry host.
        let default = cache_repo(None).unwrap().unwrap();
        assert!(default.starts_with('/'), "not absolute: {default}");
        // A relative path would be misread as a registry host; refuse it.
        assert!(cache_repo(Some("./cache")).is_err());
    }

    #[test]
    fn the_shared_cache_store_is_never_a_build_cache() {
        let homes = vk_testchild::Homes::new("cache-repo-task-store");
        let root = crate::sharedcache::store_root().unwrap();
        crate::sharedcache::open_store(&root, crate::sharedcache::Missing::Create).unwrap();
        let link = homes.dir().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let file_url = format!("file://{}", root.display());
        for named in [
            root.display().to_string(),
            file_url,
            link.display().to_string(),
        ] {
            let err = cache_repo(Some(&named)).unwrap_err();
            assert!(
                format!("{err:#}").contains("shared cache store"),
                "{named}: {err:#}"
            );
        }
        let other = homes.dir().join("build-cache");
        std::fs::create_dir(&other).unwrap();
        let other = other.display().to_string();
        assert_eq!(cache_repo(Some(&other)).unwrap(), Some(other));
        // Nor is the builtin store when it leads there: `vk registry gc` refuses it too.
        let builtin = vk_registry::located_default_root().unwrap();
        std::fs::create_dir_all(builtin.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&root, &builtin).unwrap();
        for store in [cache_store(None), cache_store(Some("none"))] {
            let err = store.unwrap_err();
            assert!(format!("{err:#}").contains("shared cache store"), "{err:#}");
        }
    }

    // Where `vk registry status`/`gc` and `vk paths` look when no `--root` says otherwise:
    // the store the configured cache uses, not the builtin default it was pointed away
    // from. A cache on a `vk-registry` server has no store here, and is reported as the
    // server it is rather than as a failure to resolve one.
    #[test]
    fn cache_store_follows_the_configured_cache() {
        let _homes = vk_testchild::Homes::new("cache-store");
        let default = CacheStore::Dir(vk_registry::located_default_root().unwrap());
        assert_eq!(cache_store(None).unwrap(), default);
        assert_eq!(
            cache_store(Some("/srv/vk-cache")).unwrap(),
            CacheStore::Dir(PathBuf::from("/srv/vk-cache"))
        );
        assert_eq!(
            cache_store(Some("file:///srv/vk-cache")).unwrap(),
            CacheStore::Dir(PathBuf::from("/srv/vk-cache"))
        );
        // caching off: nothing names a store, so the builtin one — where anything cached
        // before it was turned off still is — is what gets reported.
        assert_eq!(cache_store(Some("none")).unwrap(), default);
        // a server: its store is on that host, which is the answer rather than an error
        assert_eq!(
            cache_store(Some("127.0.0.1:5000")).unwrap(),
            CacheStore::Server("127.0.0.1:5000".to_string())
        );
        // and a setting that names no store at all stays an error, not a phantom server or
        // a store at a path relative to wherever `vk` was run from
        assert!(cache_store(Some("./cache")).is_err());
        assert!(cache_store(Some("")).is_err());
        assert!(cache_store(Some("  ")).is_err());
        assert!(cache_store(Some("file://")).is_err());
        assert!(cache_store(Some("file://srv/vk-cache")).is_err());
    }
}
