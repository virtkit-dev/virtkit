//! Shared caches: named caches in a content-addressed store of their own, which the guests
//! of `vk dev` environments and of `vk run --shared-cache` reach through their registry
//! proxy. `[dev.cache] shared` and `--shared-cache` select the names it serves (the run's `lend_shared_caches`).
//!
//! To the proxy, each shared cache is an area, as a CI job's namespace alias is: its name is
//! the alias, its repositories those under `dev/<alias>`. Each run that asks for shared
//! caches serves the store itself, on a loopback port behind a credential made for that
//! run, and lends it to its guests through a proxy confined to the areas
//! ([`crate::regproxy::Scope::Areas`]). The proxy confines names only: a guest that
//! knows a digest reads it whichever area it was pushed to. So the store must hold nothing
//! but shared cache content — never the build cache — and is one `vk` made for the purpose and
//! this user alone can reach ([`open_store`]). The runs using a store share its build-once
//! locks ([`vk_registry::lock::LockManager::host_shared`]), so a task two environments want
//! can be built by one of them and restored by the other. sccache reads and writes an area's
//! plain files over the store's S3 view (`/s3/job/<alias>/…`). The `sccache` area uses a
//! flat store ([`flat_bindings`]) with its own `[gc] sccache_max` limit.

use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use vk_hub_proto::dispatch::Area;
use vk_hub_proto::token::{MAX_PREFIX_LEN, RESERVED_COMPONENTS, servable_prefix, valid_component};

use crate::oci::Creds;
use crate::regproxy::{GUEST_HOST, ProxyCfg};

/// The repository prefix every area of the store lies under, `<AREA_ROOT>/<alias>`.
const AREA_ROOT: &str = "dev";

/// The only shared cache with a flat store.
const FLAT_ALIAS: &str = "sccache";

/// This process's `[gc] sccache_max`, set by [`set_sccache_max`].
static SCCACHE_MAX: std::sync::OnceLock<Option<crate::config::Limit>> = std::sync::OnceLock::new();

/// Record `[gc] sccache_max` for stores this process serves. An unset limit uses the default.
pub fn set_sccache_max(limit: Option<crate::config::Limit>) {
    let _ = SCCACHE_MAX.set(limit);
}

/// Return the [`FLAT_ALIAS`] binding with `[gc] sccache_max` evaluated on the filesystem of
/// the store `root` ([`open_store`]).
pub fn flat_bindings(
    root: &vk_fs::Dir,
    gc: &crate::config::Gc,
) -> Result<Vec<vk_registry::flat::FlatBinding>> {
    let space = root
        .statvfs()
        .with_context(|| format!("sizing the filesystem of {}", root.shown().display()))?;
    let total = space.f_blocks.saturating_mul(space.f_frsize);
    let cap = gc
        .sccache_max(total)
        .map_or(vk_registry::flat::UNCAPPED, |c| c.max(1));
    Ok(vec![vk_registry::flat::FlatBinding::new(
        &area(FLAT_ALIAS).prefix,
        cap,
    )])
}

/// The file that marks a directory as a shared cache store `vk` made: what tells it from a
/// store of anything else before it is served or collected.
const MARKER: &str = "vk-shared-cache";

/// The store: `shared-cache` under the scratch base ([`crate::config::default_scratch_base`]),
/// so `$XDG_CACHE_HOME/virtkit/shared-cache`, else `~/.cache/virtkit/shared-cache`, beside the
/// build cache's default store. Everything in it can be rebuilt.
pub fn store_root() -> Result<PathBuf> {
    Ok(crate::config::default_scratch_base()
        .context("resolving the shared cache store dir")?
        .join("shared-cache"))
}

/// Why `alias` cannot name an area, if it cannot: an area is the repositories under
/// `<AREA_ROOT>/<alias>`, so the alias is one repository name component and the prefix one
/// the registry serves ([`servable_prefix`], what the proxy holds it to at a boot).
pub fn check_alias(alias: &str) -> Result<(), String> {
    if !valid_component(alias) {
        return Err(
            "is not a repository name component (lowercase ASCII letters and digits, \
             separated by `.`, `_`, `__` or hyphens)"
                .into(),
        );
    }
    if RESERVED_COMPONENTS.contains(&alias) {
        return Err("is a name the registry keeps for its own layout".into());
    }
    let prefix = area(alias).prefix;
    if prefix.len() > MAX_PREFIX_LEN {
        return Err(format!(
            "is longer than {} bytes",
            MAX_PREFIX_LEN - AREA_ROOT.len() - 1
        ));
    }
    if !servable_prefix(&prefix) {
        return Err("names no repository prefix the registry serves".into());
    }
    Ok(())
}

/// `aliases` sorted, each once: their order means nothing, so an environment's identity and
/// what its guest is told do not change with it.
pub fn canonical(aliases: &[String]) -> Vec<String> {
    let mut aliases = aliases.to_vec();
    aliases.sort_unstable();
    aliases.dedup();
    aliases
}

/// The area `alias` names: the same repositories for every environment using the store.
fn area(alias: &str) -> Area {
    Area {
        alias: alias.to_string(),
        prefix: format!("{AREA_ROOT}/{alias}"),
    }
}

/// The variables that tell a guest's tools of its shared caches: `VK_REGISTRY_AREAS` is
/// the older name of `VK_REGISTRY_CACHES`, kept for the scripts CI jobs taught it to.
pub const GUEST_ENV: [&str; 3] = ["VK_REGISTRY", "VK_REGISTRY_CACHES", "VK_REGISTRY_AREAS"];

/// What tells a guest's tools of its shared caches: where the registry is, and each name
/// with what it may do there — read, write and lock.
pub fn guest_env(aliases: &[String]) -> Vec<(String, String)> {
    let caches: Vec<String> = canonical(aliases)
        .iter()
        .map(|a| format!("{a}=rwl"))
        .collect();
    let caches = caches.join(" ");
    let [registry, caches_var, areas_var] = GUEST_ENV;
    vec![
        (registry.to_string(), format!("http://{GUEST_HOST}")),
        (caches_var.to_string(), caches.clone()),
        (areas_var.to_string(), caches),
    ]
}

/// The config key that asks for shared caches, as diagnostics name it.
pub const DEV_SHARED: &str = "`[dev.cache] shared`";

/// The flag that asks for shared caches, as diagnostics name it.
pub const RUN_SHARED: &str = "--shared-cache";

/// With shared caches on, reserve the [`guest_env`] variables, so an override cannot point
/// guest tools at another registry or at caches the proxy does not serve. Errors name the
/// variable's source (`what`) and the flag or config key that asked for the caches
/// (`asked_as`).
pub fn refuse_guest_env<'a>(
    aliases: &[String],
    names: impl IntoIterator<Item = &'a str>,
    what: &str,
    asked_as: &str,
) -> Result<()> {
    if aliases.is_empty() {
        return Ok(());
    }
    if let Some(name) = names.into_iter().find(|n| GUEST_ENV.contains(n)) {
        bail!(
            "{what} sets {name}, which {asked_as} sets for the guest: remove it there, or \
             drop the shared caches"
        );
    }
    Ok(())
}

/// Serve the store at `root` on the current runtime, for as long as it runs, and return the
/// proxy configuration that lends it within `aliases`' areas. The server listens on a
/// loopback port of its own behind a bearer token made here, which the proxy presents for
/// its guests: they never see it.
pub async fn serve(root: &Path, aliases: &[String]) -> Result<ProxyCfg> {
    let open = || open_store(root, Missing::Create)?.context("the shared cache store was not made");
    serve_in(open, aliases).await
}

/// [`serve`] the store `open` gives, as [`open_store`] checked it, once `aliases` are found
/// servable.
async fn serve_in(
    open: impl FnOnce() -> Result<vk_fs::Dir>,
    aliases: &[String],
) -> Result<ProxyCfg> {
    if aliases.is_empty() {
        bail!("the shared cache store is served for at least one shared cache");
    }
    let token = token()?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context("binding the shared cache")?;
    let addr = listener
        .local_addr()
        .context("reading the shared cache's address")?;
    // Built before anything is served, so a bad alias leaves no server behind.
    let areas: Vec<Area> = canonical(aliases).iter().map(|a| area(a)).collect();
    let cfg = ProxyCfg::for_areas(
        &format!("http://{addr}"),
        Creds {
            token: Some(token.clone()),
            ..Creds::anonymous()
        },
        &areas,
    )?;
    let state = Arc::new(state(open()?, token, aliases)?);
    tokio::spawn(async move {
        if let Err(e) = vk_registry::serve_unannounced_on(listener, state).await {
            eprintln!("virtkit: the shared cache stopped serving: {e:#}");
        }
    });
    Ok(cfg)
}

/// The server's state over the store `root` ([`open_store`]): the S3 view enabled and the
/// flat store bound when `aliases` includes `sccache`. Serving processes share the store's
/// locks. The bearer `token` grants access to the enabled API. The guest proxy limits that
/// access to [`crate::regproxy::Scope::Areas`].
fn state(root: vk_fs::Dir, token: String, aliases: &[String]) -> Result<vk_registry::ServerState> {
    let gc = crate::config::Gc {
        sccache_max: SCCACHE_MAX.get().copied().flatten(),
        ..Default::default()
    };
    let flat = match aliases.iter().any(|a| a == FLAT_ALIAS) {
        true => flat_bindings(&root, &gc)?,
        false => Vec::new(),
    };
    let mut cfg =
        vk_registry::ServerConfig::local_in((std::net::Ipv4Addr::LOCALHOST, 0).into(), root);
    let root = cfg.root.clone();
    cfg.s3 = true;
    cfg.flat = flat;
    // vk can use older shared caches without migrating them.
    cfg.embedded = true;
    let mut state = cfg
        .into_state()
        .with_context(|| format!("opening the shared cache store {}", root.display()))?;
    state.auth = vk_registry::Authenticator::Shared(vk_registry::auth::Auth::Bearer { token });
    state.locks = vk_registry::lock::LockManager::host_shared(&root)
        .with_context(|| format!("sharing the locks of {}", root.display()))?;
    Ok(state)
}

/// What [`open_store`] does where there is no store.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// Make one, private to this user and marked as the shared cache store's.
    Create,
    /// Leave things as they are: `Ok(None)`.
    Leave,
}

/// The shared cache store at `root`, checked: a directory of this user's that no other user
/// can reach, not a symbolic link, and one `vk` made for the shared cache ([`MARKER`]).
/// Anything else is refused rather than served or collected: a directory open to others is
/// not the private store the guests are promised, a link may lead a sweep to another store,
/// and a store of something else — a build cache, say — would be read by digest through the
/// areas and have its tags expired as a task's.
///
/// Owner, mode and contents are read through one descriptor on the directory, so they are
/// one directory's; that descriptor is what is returned, for the store to be served and
/// collected through, whatever `root` names by then.
pub fn open_store(root: &Path, missing: Missing) -> Result<Option<vk_fs::Dir>> {
    let at = root.display();
    if missing == Missing::Create {
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {at}")),
        }
    }
    let dir = match vk_fs::Dir::open_nofollow(root) {
        Ok(dir) => dir,
        Err(e) => {
            let e = anyhow::Error::from(e);
            return match std::fs::symlink_metadata(root) {
                Err(gone) if gone.kind() == std::io::ErrorKind::NotFound => match missing {
                    Missing::Leave => Ok(None),
                    Missing::Create => {
                        Err(e.context(format!("opening the shared cache store {at}")))
                    }
                },
                Ok(m) if m.file_type().is_symlink() => Err(anyhow::anyhow!(
                    "the shared cache store {at} is a symbolic link: remove the link, and `vk` \
                     makes a store there"
                )),
                Ok(m) if !m.is_dir() => Err(anyhow::anyhow!(
                    "the shared cache store {at} is not a directory: move it away, and `vk` \
                     makes a store there"
                )),
                _ => Err(e.context(format!("opening the shared cache store {at}"))),
            };
        }
    };
    let st = dir
        .stat()
        .with_context(|| format!("reading the shared cache store {at}"))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if st.uid != unsafe { libc::geteuid() } {
        bail!(
            "the shared cache store {at} belongs to another user (uid {}): move it away, and \
             `vk` makes a store of your own there",
            st.uid
        );
    }
    if st.mode & 0o077 != 0 {
        bail!(
            "the shared cache store {at} is open to other users (mode {:04o}): `chmod 700` it \
             if you trust what it holds, or remove it",
            st.mode & 0o7777
        );
    }
    let names = vk_fs::dir_names(dir.as_fd())
        .with_context(|| format!("reading the shared cache store {at}"))?;
    if names.iter().any(|n| n == MARKER) {
        return Ok(Some(dir));
    }
    if !names.is_empty() {
        bail!(
            "{at} is not a shared cache store `vk` made (it has no `{MARKER}` file) and is not \
             empty: move it away, and `vk` makes a store there"
        );
    }
    if missing == Missing::Leave {
        // Nothing in it to collect, and looking at a store is not what makes one.
        return Ok(None);
    }
    match vk_fs::create_file_in(dir.as_fd(), MARKER.as_ref(), 0o600) {
        Ok(mut f) => f
            .write_all(b"virtkit shared cache store\n")
            .with_context(|| format!("writing {at}/{MARKER}"))?,
        // Another run marked it meanwhile.
        Err(e)
            if e.root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) => {}
        Err(e) => return Err(e.context(format!("writing {at}/{MARKER}"))),
    }
    Ok(Some(dir))
}

/// Whether `dir` is the shared cache store's directory, reached by whatever path: a build
/// cache must never be kept there ([`open_store`]). A directory that does not exist yet is
/// not; a build cache made there later is refused as the store's when the store is opened.
pub fn is_store(dir: &Path) -> bool {
    let Ok(root) = store_root() else {
        return false;
    };
    match (std::fs::metadata(dir), std::fs::metadata(&root)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Whether the directory `dir`, open, is marked as a shared cache store: [`is_store`] of what is
/// about to be used rather than of a path to it.
pub fn is_marked(dir: &vk_fs::Dir) -> std::io::Result<bool> {
    dir.at(MARKER).exists()
}

/// 256 random bits in hex: never mistaken for a hub token, which starts with a prefix of
/// its own.
fn token() -> Result<String> {
    let mut token = String::with_capacity(64);
    for _ in 0..4 {
        token.push_str(&crate::scratch::random_nonce()?);
    }
    debug_assert!(!token.starts_with(vk_hub_proto::token::TOKEN_PREFIX));
    Ok(token)
}

/// Requests through a proxy, for tests here and in vk-driver.
#[cfg(any(test, feature = "test-util"))]
pub mod testutil {
    /// Dial `socket` once and send `req`, an HTTP/1.1 request closing its connection; return
    /// the status and the whole response.
    pub async fn ask(socket: &crate::regproxy::ProxySocket, req: String) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut conn = crate::regproxy::connect(
            socket,
            crate::regproxy::euid(),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8_lossy(&out).into_owned();
        let status = out
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status in {out:?}"));
        (status, out)
    }

    /// An HTTP/1.1 request to `registry.vk` that closes its connection.
    pub fn request(method: &str, target: &str, headers: &str, body: &str) -> String {
        format!(
            "{method} {target} HTTP/1.1\r\nhost: registry.vk\r\nconnection: close\r\n\
             content-length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn the_store_is_a_cache() {
        let homes = vk_testchild::Homes::new("sharedcache-root");
        assert_eq!(
            store_root().unwrap(),
            homes.dir().join("XDG_CACHE_HOME/virtkit/shared-cache")
        );
    }

    #[test]
    fn a_guest_is_told_of_its_shared_caches_in_one_order() {
        let told = |aliases: &[&str]| {
            guest_env(&aliases.iter().map(|a| a.to_string()).collect::<Vec<_>>())
        };
        let env = told(&["task-cache", "other", "task-cache"]);
        assert_eq!(
            env,
            [
                ("VK_REGISTRY".to_string(), "http://registry.vk".to_string()),
                (
                    "VK_REGISTRY_CACHES".to_string(),
                    "other=rwl task-cache=rwl".to_string()
                ),
                (
                    "VK_REGISTRY_AREAS".to_string(),
                    "other=rwl task-cache=rwl".to_string()
                ),
            ]
        );
        assert_eq!(told(&["other", "task-cache"]), env);
    }

    #[test]
    fn an_alias_names_a_prefix_the_registry_serves() {
        let longest = "a".repeat(MAX_PREFIX_LEN - AREA_ROOT.len() - 1);
        for good in ["task-cache", "a.b", "a__b", "a--b", "0", longest.as_str()] {
            assert_eq!(check_alias(good), Ok(()), "{good:?}");
        }
        let too_long = format!("{longest}a");
        for (bad, why) in [
            ("", "repository name component"),
            ("A", "repository name component"),
            ("a/b", "repository name component"),
            ("a b", "repository name component"),
            ("..", "repository name component"),
            ("tags", "keeps for its own layout"),
            ("blobs", "keeps for its own layout"),
            ("manifests", "keeps for its own layout"),
            (too_long.as_str(), "longer than 251 bytes"),
        ] {
            let err = check_alias(bad).unwrap_err();
            assert!(err.contains(why), "{bad:?}: {err}");
        }
    }

    fn mode_of(dir: &Path) -> u32 {
        std::fs::symlink_metadata(dir).unwrap().mode() & 0o7777
    }

    fn set_mode(dir: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Where the store [`open_store`] returned was opened.
    fn opened(root: &Path, missing: Missing) -> Option<PathBuf> {
        open_store(root, missing)
            .unwrap()
            .map(|d| d.shown().to_path_buf())
    }

    /// A store is made private and marked; looked at, an absent or empty one is left alone.
    #[test]
    fn a_store_is_made_private_and_marked() {
        let dir = crate::testtmp::Scratch::dir("sharedcache-made");
        let root = dir.join("parent/task-cache");
        assert_eq!(opened(&root, Missing::Leave), None);
        assert!(!root.exists(), "looking makes nothing");
        std::fs::create_dir_all(&root).unwrap();
        set_mode(&root, 0o700);
        assert_eq!(opened(&root, Missing::Leave), None);
        assert!(!root.join(MARKER).exists(), "looking marks nothing");

        assert_eq!(opened(&root, Missing::Create), Some(root.clone()));
        assert!(root.join(MARKER).is_file());
        assert_eq!(opened(&root, Missing::Leave), Some(root.clone()));
        let fresh = dir.join("fresh");
        assert_eq!(opened(&fresh, Missing::Create), Some(fresh.clone()));
        assert_eq!(mode_of(&fresh), 0o700);
    }

    /// Whatever is at the store's place and is not a private store `vk` made is refused,
    /// to serve and to collect alike, and left as it is.
    #[test]
    fn anything_but_a_private_store_of_its_own_is_refused() {
        let dir = crate::testtmp::Scratch::dir("sharedcache-refused");
        let refused = |root: &Path, why: &str| {
            for missing in [Missing::Create, Missing::Leave] {
                let err = open_store(root, missing).unwrap_err();
                assert!(format!("{err:#}").contains(why), "{why}: {err:#}");
            }
        };

        // Open to other users, even one `vk` made.
        let open = dir.join("open");
        open_store(&open, Missing::Create).unwrap();
        for mode in [0o750, 0o705, 0o770] {
            set_mode(&open, mode);
            refused(&open, "open to other users");
            assert_eq!(mode_of(&open), mode, "the mode is left as it is");
        }

        // A link, even to a store `vk` made.
        let store = dir.join("store");
        open_store(&store, Missing::Create).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        refused(&link, "symbolic link");
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        refused(&dangling, "symbolic link");
        assert!(!dir.join("nowhere").exists());

        // Not a directory.
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        refused(&file, "not a directory");

        // A store of something else: never adopted, never marked.
        let other = dir.join("other");
        vk_registry::Store::new(other.clone()).unwrap();
        set_mode(&other, 0o700);
        refused(&other, "not a shared cache store");
        assert!(!other.join(MARKER).exists());
    }

    /// The proxy reaches the store it serves itself directly, whatever HTTP proxy the
    /// environment names: the request carries the store's credential.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_http_proxy_stands_between_the_proxy_and_the_store() {
        const CHILD: &str = "VK_TEST_TASKCACHE_HTTP_PROXY";
        const NAME: &str =
            "sharedcache::tests::no_http_proxy_stands_between_the_proxy_and_the_store";
        let Some(dir) = vk_testchild::child_marker(CHILD).map(PathBuf::from) else {
            let _guard = vk_testchild::env_guard();
            let dir = crate::testtmp::Scratch::dir("sharedcache-http-proxy");
            // A proxy nothing listens on: a request sent to it fails. Its port is the local
            // end of a live connection, which no listener can bind while the test runs.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let held = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let proxy = format!("http://{}", held.local_addr().unwrap());
            let mut cmd = vk_testchild::child_test(NAME);
            for var in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
                cmd.env_remove(var);
            }
            for var in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
                cmd.env(var, &proxy);
            }
            let output = cmd.env(CHILD, &*dir).output().unwrap();
            drop((held, listener));
            vk_testchild::ran_alone(NAME, &output);
            return;
        };
        let _ = vk_tls::install_default();
        let socket = crate::regproxy::spawn(
            serve(&dir.join("task-cache"), &["task-cache".into()])
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        let (status, ping) = ask(&socket, request("GET", "/v2/", "", "")).await;
        assert_eq!(status, 200, "{ping}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serves_older_shared_caches_without_a_migration_hint() {
        const CHILD: &str = "VK_TEST_SHAREDCACHE_UNSHARDED";
        const NAME: &str =
            "sharedcache::tests::serves_older_shared_caches_without_a_migration_hint";
        let Some(dir) = vk_testchild::child_marker(CHILD).map(PathBuf::from) else {
            let dir = crate::testtmp::Scratch::dir("sharedcache-unsharded");
            let output = {
                let _guard = vk_testchild::env_guard();
                vk_testchild::child_test(NAME)
                    .env(CHILD, &*dir)
                    .output()
                    .unwrap()
            };
            vk_testchild::ran_alone(NAME, &output);
            let hint = b"migrate-layout";
            assert!(
                !output.stderr.windows(hint.len()).any(|w| w == hint),
                "{output:?}"
            );
            return;
        };
        vk_tls::install_default().unwrap();
        let root = dir.join("shared-cache");
        open_store(&root, Missing::Create).unwrap();
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        let socket = crate::regproxy::spawn(serve(&root, &["task-cache".into()]).await.unwrap())
            .await
            .unwrap();
        let (status, ping) = ask(&socket, request("GET", "/v2/", "", "")).await;
        assert_eq!(status, 200, "{ping}");
        let layout = root.join(vk_registry::layout::LAYOUT_FILE);
        assert!(!layout.try_exists().unwrap());
    }

    /// What a run with areas sets up, short of a guest: two of them over one store, each its
    /// own server and proxy. Through one, a task's output is pushed and tagged by the alias;
    /// through the other, both are read, a lock the first took is found taken, and no name
    /// outside the areas is reached.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_runs_share_the_store_and_its_locks() {
        use sha2::Digest;

        let _ = vk_tls::install_default();
        let dir = crate::testtmp::Scratch::dir("sharedcache-serve");
        let root = dir.join("task-cache");
        let aliases = ["task-cache".to_string()];
        let one = crate::regproxy::spawn(serve(&root, &aliases).await.unwrap())
            .await
            .unwrap();
        let two = crate::regproxy::spawn(serve(&root, &aliases).await.unwrap())
            .await
            .unwrap();
        assert_eq!(mode_of(&root), 0o700, "the store is this user's alone");
        assert!(
            root.join(MARKER).is_file(),
            "and marked as the shared cache store's"
        );

        let (status, ping) = ask(&one, request("GET", "/v2/", "", "")).await;
        assert_eq!(status, 200, "{ping}");

        let chunk = "a task's output";
        let digest: String = sha2::Sha256::digest(chunk.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let digest = format!("sha256:{digest}");
        let (status, started) = ask(
            &one,
            request("POST", "/v2/job/task-cache/ns/blobs/uploads/", "", ""),
        )
        .await;
        assert_eq!(status, 202, "{started}");
        let location = started
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("location")
                    .then(|| value.trim().to_string())
            })
            .expect("an upload has a location");
        assert!(
            location.starts_with("/v2/dev/task-cache/ns/blobs/uploads/"),
            "{location}"
        );
        let sep = if location.contains('?') { '&' } else { '?' };
        let (status, pushed) = ask(
            &one,
            request(
                "PUT",
                &format!("{location}{sep}digest={digest}"),
                "content-type: application/octet-stream\r\n",
                chunk,
            ),
        )
        .await;
        assert_eq!(status, 201, "{pushed}");

        const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest, "size": chunk.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest, "size": chunk.len(),
            }],
        })
        .to_string();
        let tag = "/v2/job/task-cache/ns/manifests/key";
        let (status, put) = ask(
            &one,
            request(
                "PUT",
                tag,
                &format!("content-type: {MANIFEST}\r\n"),
                &manifest,
            ),
        )
        .await;
        assert_eq!(status, 201, "{put}");

        // The other run's guest reads what the first one wrote.
        let (status, got) = ask(&two, request("GET", tag, "", "")).await;
        assert_eq!(status, 200, "{got}");
        assert!(got.contains(&manifest), "{got}");
        let blob = format!("/v2/job/task-cache/ns/blobs/{digest}");
        let (status, got) = ask(&two, request("GET", &blob, "", "")).await;
        assert_eq!(status, 200, "{got}");
        assert!(got.contains(chunk), "{got}");

        // A lock taken through one run is taken for the other too.
        let acquire = request(
            "POST",
            "/lock/acquire?name=job/task-cache/ns:key&ttl=30&wait=0",
            "x-vk-lock-holder: a guest\r\n",
            "",
        );
        let (status, taken) = ask(&one, acquire.clone()).await;
        assert_eq!(status, 200, "{taken}");
        assert!(taken.contains("dev/task-cache/ns:key"), "{taken}");
        let (status, busy) = ask(&two, acquire).await;
        assert_eq!(status, 409, "{busy}");

        // Neither reaches a name outside its areas, nor the plain files.
        for (method, target) in [
            ("GET", "/v2/other/manifests/key".to_string()),
            ("GET", format!("/v2/other/blobs/{digest}")),
            ("POST", "/lock/acquire?name=other:key".to_string()),
            ("GET", "/files/dev/task-cache/x".to_string()),
        ] {
            let (status, refused) = ask(&two, request(method, &target, "", "")).await;
            assert_eq!(status, 403, "{method} {target}: {refused}");
        }
    }

    /// Every file below `dir` and what it holds, by name below `dir`.
    fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                    todo.push(p);
                } else {
                    let bytes = std::fs::read(&p).unwrap();
                    out.push((p.strip_prefix(dir).unwrap().to_path_buf(), bytes));
                }
            }
        }
        out.sort();
        out
    }

    /// The store served is the directory [`open_store`] checked: what is pushed lands there
    /// once it is moved away, and a store `vk` made at its path since is left as it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_store_checked_is_the_one_served() {
        use sha2::Digest;

        let _ = vk_tls::install_default();
        let dir = crate::testtmp::Scratch::dir("sharedcache-checked");
        let root = dir.join("task-cache");
        let checked = open_store(&root, Missing::Create).unwrap().unwrap();
        let moved = dir.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        open_store(&root, Missing::Create).unwrap().unwrap();
        let decoy = tree(&root);

        let aliases = ["task-cache".to_string()];
        let proxy = crate::regproxy::spawn(serve_in(|| Ok(checked), &aliases).await.unwrap())
            .await
            .unwrap();
        let chunk = "pushed after the check";
        let hex: String = sha2::Sha256::digest(chunk.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (status, started) = ask(
            &proxy,
            request("POST", "/v2/job/task-cache/ns/blobs/uploads/", "", ""),
        )
        .await;
        assert_eq!(status, 202, "{started}");
        let location = started
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("location")
                    .then(|| value.trim().to_string())
            })
            .expect("an upload has a location");
        let sep = if location.contains('?') { '&' } else { '?' };
        let (status, pushed) = ask(
            &proxy,
            request(
                "PUT",
                &format!("{location}{sep}digest=sha256:{hex}"),
                "content-type: application/octet-stream\r\n",
                chunk,
            ),
        )
        .await;
        assert_eq!(status, 201, "{pushed}");

        assert!(moved.join(vk_registry::layout::LAYOUT_FILE).is_file());
        let stored = |pool: &str| moved.join(pool).join(&hex[..2]).join(&hex).is_file();
        assert!(stored("blobs/sha256") || stored("blobs/zstd"));
        assert_eq!(tree(&root), decoy);
    }

    /// sccache's S3 requests reach an area's plain files by the alias a CI job uses: its
    /// startup probe and a sharded key are written, read and stated as files of the area's
    /// flat store, another area's objects stay tags, and a missing key is `NoSuchKey`. Unconfigured areas, listings, multipart
    /// uploads, deletes and direct `/files/` access are refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sccache_reaches_an_areas_objects_over_s3() {
        let _ = vk_tls::install_default();
        let dir = crate::testtmp::Scratch::dir("sharedcache-s3");
        let root = dir.join("task-cache");
        let aliases = ["sccache".to_string(), "task-cache".to_string()];
        let proxy = crate::regproxy::spawn(serve(&root, &aliases).await.unwrap())
            .await
            .unwrap();
        // An unsigned request may carry the UNSIGNED-PAYLOAD marker and a date, which the
        // proxy passes on.
        let amz = "x-amz-content-sha256: UNSIGNED-PAYLOAD\r\nx-amz-date: 20261125T000000Z\r\n";
        for (key, body) in [
            (".sccache_check", "Hello, World!"),
            ("a/b/c/0123abcd", "obj"),
        ] {
            let target = format!("/s3/job/sccache/{key}");
            let (status, put) = ask(&proxy, request("PUT", &target, amz, body)).await;
            assert_eq!(status, 200, "{put}");
            let (status, got) = ask(&proxy, request("GET", &target, amz, "")).await;
            assert_eq!(status, 200, "{got}");
            assert!(got.contains(body), "{got}");
            let (status, head) = ask(&proxy, request("HEAD", &target, "", "")).await;
            assert_eq!(status, 200, "{head}");
        }
        let (status, miss) = ask(&proxy, request("GET", "/s3/job/sccache/a/b/c/ff", "", "")).await;
        assert_eq!(status, 404, "{miss}");
        assert!(miss.contains("NoSuchKey"), "{miss}");
        // The sccache area's objects are files of its flat store, not tags.
        let objects = root.join("flat/dev+sccache/objects");
        for key in ["dev/sccache/.sccache_check", "dev/sccache/a/b/c/0123abcd"] {
            use sha2::Digest as _;
            let hash: String = sha2::Sha256::digest(key.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let file = objects.join(&hash[..2]).join(&hash);
            assert!(file.is_file(), "{}", file.display());
        }
        assert!(!root.join("repos/files/dev/sccache").exists());
        // Another area's objects stay tags.
        let (status, put) = ask(&proxy, request("PUT", "/s3/job/task-cache/x/y", amz, "t")).await;
        assert_eq!(status, 200, "{put}");
        assert!(root.join("repos/files/dev/task-cache/x/tags/y").is_file());

        for (method, target) in [
            ("GET", "/s3/job/other/x"),
            ("GET", "/s3/dev/other/x"),
            ("PUT", "/s3/dev/x"),
            ("GET", "/s3/job/sccache/?list-type=2"),
            ("POST", "/s3/job/sccache/x?uploads"),
            ("DELETE", "/s3/job/sccache/.sccache_check"),
            ("GET", "/files/dev/sccache/.sccache_check"),
        ] {
            let (status, refused) = ask(&proxy, request(method, target, "", "")).await;
            assert_eq!(status, 403, "{method} {target}: {refused}");
        }
    }

    #[tokio::test]
    async fn a_bad_alias_serves_nothing() {
        let dir = crate::testtmp::Scratch::dir("sharedcache-bad-alias");
        let root = dir.join("task-cache");
        assert!(serve(&root, &[]).await.is_err());
        let err = serve(&root, &["a/b".to_string()]).await.err().unwrap();
        assert!(format!("{err:#}").contains("a/b"), "{err:#}");
        assert!(!root.exists(), "no store is made for a refused run");
    }
}
