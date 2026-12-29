//! Server configuration: listen address, store root, relay upstreams, TLS, and client
//! auth.
//!
//! The listen address and store root usually come from the CLI; the TOML config file
//! carries the relay `[[upstream]]` entries, the TLS cert/key, and the client-auth model
//! — `mode` plus either the shared-secret credentials or `accounts_db` (and may name
//! addr/root, for the flags that were not passed). No upstreams ⇒ a plain local registry;
//! no TLS ⇒ plain HTTP; no auth ⇒ open. A central, network-exposed deployment sets all
//! three.

use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio_rustls::TlsAcceptor;
use vk_hub_proto::registry::GcPolicy;

use crate::accounts;
use crate::auth::Auth;
use crate::lock::LockManager;
use crate::oidc::{OidcClient, OidcConfig};
use crate::relay::Upstream;
use crate::{ServerState, Store};

mod help;
pub use help::config_file_help;

/// The client-auth model for the whole server — mutually exclusive, chosen once at
/// startup. See `DESIGN.md`'s "Accounts, OIDC, and scoped API keys".
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum AuthMode {
    /// One shared secret for every client (`token_file`/`username`+`password_file`),
    /// or none — today's model.
    #[default]
    SharedSecret,
    /// Per-user OIDC sessions + per-key scoped API keys, backed by an `accounts::Db`.
    Accounts,
}

/// Whether and where `serve` binds the accounts admin socket — the local operator
/// channel the `vk-registry accounts` CLI uses so it does not need the db to itself.
/// Only accounts mode has one; see `DESIGN.md`'s "the operator CLI".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AdminSocket {
    /// Nothing was said about it: `admin.sock` beside the accounts db in accounts mode, and
    /// nothing at all in shared-secret mode (there are no accounts to administer). Distinct
    /// from [`AdminSocket::Default`] only so that a file naming *any* of the three
    /// spellings outside accounts mode is refused the same way, rather than `true` alone
    /// being silently ignored.
    #[default]
    Unset,
    /// `true`: the default path, stated.
    Default,
    /// Bind nothing. The CLI then works only with the server stopped, as it once always
    /// did.
    Off,
    /// A path the operator named, rather than the one beside the db.
    At(PathBuf),
}

/// Resolved server configuration, ready to turn into a [`ServerState`] (+ a TLS acceptor).
pub struct ServerConfig {
    pub addr: SocketAddr,
    pub root: PathBuf,
    /// The image store's root, already open and checked: served in place of whatever `root`
    /// names by then, which only says where it is ([`ServerConfig::local_in`]).
    pub root_dir: Option<Arc<vk_fs::Dir>>,
    /// The same of the artifact store's root, `[artifacts] root`.
    pub artifacts_dir: Option<Arc<vk_fs::Dir>>,
    pub upstreams: Vec<UpstreamSpec>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Static bearer token file; when set, clients authenticate with it.
    pub token_file: Option<PathBuf>,
    /// HTTP Basic username (+ `password_file`); an alternative to `token_file`.
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    pub mode: AuthMode,
    /// Where the accounts db lives, in `mode = "accounts"`. Defaults to
    /// `<root>/accounts/accounts.db` when unset.
    pub accounts_db: Option<PathBuf>,
    /// Whether `serve` also listens on the accounts admin socket, in `mode = "accounts"`.
    pub admin_socket: AdminSocket,
    /// `[oidc]`, required in `mode = "accounts"` — it is the only login path that mode
    /// has.
    pub oidc: Option<OidcSpec>,
    /// Serve `/s3/<bucket>/<key>`, the S3 view of the plain files `/files/` serves
    /// (default: true).
    pub s3: bool,
    /// Connections served at once; past it, new ones wait in the listen backlog.
    pub max_connections: usize,
    /// Connections served at once from one client address (an IPv6 /64); past it, new ones
    /// are answered 503 and closed, so one host cannot take every slot of `max_connections`.
    pub max_connections_per_client: usize,
    /// `[hub]`: what a hub this registry is enrolled with may do to it.
    pub hub: HubSettings,
    /// `[[gc.prefix]]`: retention windows of their own for the tags under a prefix.
    pub gc_prefixes: Vec<GcPrefix>,
    /// `[[flat]]`: prefixes below `files/` whose objects live in flat stores.
    pub flat: Vec<crate::flat::FlatBinding>,
    /// `[artifacts]`: the pipeline artifact store served beside the image store.
    pub artifacts: Option<crate::artifacts::ArtifactsSpec>,
    /// `[artifacts] import_from`: the directories an import may read, and the directories none
    /// may be, hold or lie in. Empty: no import.
    pub import: ImportFrom,
    /// Raw blob compression favors smaller frames for remote readers and faster decoding
    /// for readers on this host.
    pub stored_frames: crate::StoredFrames,
    /// `store_layout = "sharded-v1"`: serve only if the image store, and the `[artifacts]`
    /// store if any, are sharded. Releases 0.43.0 to 0.141.x refuse the key itself, so a
    /// config carrying it keeps such a release from serving a store it would misread.
    pub require_sharded: bool,
    /// Set when another program manages the store. Skip the migration hint because
    /// users of that program may not have `vk-registry` installed.
    pub embedded: bool,
    /// The config file this was loaded from, which an update reads again before it hands
    /// over: the release it starts reads the file as it is then.
    pub source: Option<Source>,
}

/// The config file `serve` read, and the `--root` that outranks the file's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub file: PathBuf,
    pub root: Option<PathBuf>,
}

/// The stores that a config file names.
pub(crate) struct Stores {
    pub(crate) image: PathBuf,
    pub(crate) artifacts: Option<PathBuf>,
    /// Whether the registry folds files by itself: `[artifacts.fold]`.
    pub(crate) folds: bool,
}

impl Source {
    /// The image store and the `[artifacts]` store `serve` would open now, the file read once.
    pub(crate) fn stores(&self) -> Result<Stores> {
        let f = read_file(&self.file)?;
        let root = match self.root.clone().or(f.root) {
            Some(root) => root,
            None => crate::located_default_root()?,
        };
        Ok(Stores {
            image: root,
            folds: f.artifacts.as_ref().is_some_and(|a| a.fold.is_some()),
            artifacts: f.artifacts.map(|a| a.root),
        })
    }
}

/// A `[[gc.prefix]]` entry: tags under `path` (or `files/<path>`) are dropped once idle
/// for `retention_hours`, whatever the store-wide window and its floors, since the
/// operator chose it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "FileGcPrefix")]
pub struct GcPrefix {
    pub path: String,
    pub retention_hours: u64,
}

/// `[[gc.prefix]]` as written: its window in days or in hours.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileGcPrefix {
    path: String,
    retention_days: Option<u64>,
    retention_hours: Option<u64>,
}

impl TryFrom<FileGcPrefix> for GcPrefix {
    type Error = String;

    fn try_from(f: FileGcPrefix) -> Result<Self, String> {
        let retention_hours = match (f.retention_days, f.retention_hours) {
            (Some(d), None) => d.saturating_mul(24),
            (None, Some(h)) => h,
            _ => {
                return Err(format!(
                    "[[gc.prefix]] path = {:?} needs exactly one of retention_days and \
                     retention_hours",
                    f.path
                ));
            }
        };
        Ok(GcPrefix {
            path: f.path,
            retention_hours,
        })
    }
}

/// The `[hub]` table: what the hub may do to a registry enrolled with it. Nothing, by
/// default: an enrolled registry is watched, not steered, until its operator says so here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubSettings {
    /// The hub's desired state and commands this registry takes: `read-only`, `gc`,
    /// `update`.
    pub allow: Vec<String>,
    /// Ed25519 public keys, base64, an update must be signed by one of.
    pub release_keys: Vec<String>,
    /// Whether an update must be signed; by default, when `release_keys` names any.
    pub require_signed: Option<bool>,
    /// Whether an update may install an older version.
    pub allow_downgrade: bool,
    /// The shortest retention, in days, the hub may run or schedule gc with, or set on a
    /// prefix the config does not list; `None` unless the config sets it. A config window
    /// covering a prefix bounds the hub's under it either way.
    pub min_retention_days: Option<u64>,
    /// The same floor for gc's grace window. A grace of 0 is refused whatever it says.
    pub min_grace_days: u64,
    /// Take the tokens the hub signs, as well as the mode's own credentials.
    pub tokens: bool,
    /// How long, in minutes, a registry updated beside its release goes on serving the
    /// requests it has open: the transfers under way when it handed over.
    pub update_drain_minutes: u64,
}

/// `[hub] update_drain_minutes`'s default: an hour, for a large blob over a slow link.
pub const DEFAULT_UPDATE_DRAIN_MINUTES: u64 = 60;

/// `[hub] update_drain_minutes`'s ceiling: a day.
const MAX_UPDATE_DRAIN_MINUTES: u64 = 24 * 60;

impl Default for HubSettings {
    fn default() -> Self {
        HubSettings {
            allow: Vec::new(),
            release_keys: Vec::new(),
            require_signed: None,
            allow_downgrade: false,
            min_retention_days: None,
            min_grace_days: crate::DEFAULT_GC_GRACE_DAYS,
            tokens: false,
            update_drain_minutes: DEFAULT_UPDATE_DRAIN_MINUTES,
        }
    }
}

impl HubSettings {
    /// How long a registry updated beside its release goes on serving what it has open.
    pub fn update_drain(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.update_drain_minutes.saturating_mul(60))
    }

    /// Whether the hub may do what [`vk_hub_proto::registry`]'s `ALLOW_*` value `what` names.
    pub fn allows(&self, what: &str) -> bool {
        self.allow.iter().any(|a| a == what)
    }

    /// Whether the hub may run gc with these windows: `Err` with why not, when either is 0 or
    /// below its floor.
    pub fn check_gc(&self, retention_days: u64, grace_days: u64) -> Result<(), String> {
        if retention_days == 0 {
            return Err("a retention must be at least 1 day".to_string());
        }
        if grace_days == 0 {
            return Err("a grace must be at least 1 day, so pushes in flight are kept".to_string());
        }
        if let Some(min) = self.min_retention_days
            && retention_days < min
        {
            return Err(format!(
                "a retention of {retention_days} days is below this registry's [hub] \
                 min_retention_days = {min}"
            ));
        }
        if grace_days < self.min_grace_days {
            return Err(format!(
                "a grace of {grace_days} days is below this registry's [hub] min_grace_days = {}",
                self.min_grace_days
            ));
        }
        Ok(())
    }

    /// Whether the hub may schedule gc as `policy`: [`HubSettings::check_gc`]'s windows, and
    /// an interval that is not 0.
    pub fn check_gc_policy(&self, policy: &GcPolicy) -> Result<(), String> {
        if policy.every_secs == 0 {
            return Err("a gc schedule of every 0 seconds".to_string());
        }
        self.check_gc(policy.retention_days, policy.grace_days)
    }

    /// The signature policy `release_keys` and `require_signed` set for `vk-registry`
    /// releases.
    pub fn release_policy(&self) -> Result<vk_peer::release_key::Policy> {
        vk_peer::release_key::Policy::from_config_in(
            "[hub]",
            vk_peer::release_key::Program::Registry,
            &self.release_keys,
            self.require_signed,
        )
    }
}

/// The `[oidc]` config table, as declared (before its client secret is read and checked
/// by [`ServerConfig::resolve_oidc`]).
pub struct OidcSpec {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    pub public_url: String,
}

/// What a config file states about the server it would start, as stated — see
/// [`ServerConfig::file_view`].
pub struct FileView {
    /// the address it sets, if it sets one
    pub addr: Option<SocketAddr>,
    /// the store it names, if it names one
    pub root: Option<PathBuf>,
    /// whether it turns TLS on (both `tls_cert` and `tls_key`)
    pub tls: bool,
    /// the `[artifacts]` store it names, if it has one: never inside the image store, so a
    /// unit has to grant it on its own
    pub artifacts: Option<PathBuf>,
    /// the ports `[dist]` listens on, which a unit may have to let it bind
    pub dist_ports: Vec<u16>,
}

/// One upstream, as declared in the config file (before its HTTP client is built).
pub struct UpstreamSpec {
    pub prefix: String,
    pub url: String,
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
}

/// `deny_unknown_fields` is load-bearing, not tidiness: `mode` selects the auth model,
/// so a misspelt or misplaced key (`[auth] mode = ...`, say) silently starting the server
/// in shared-secret mode would hand the operator the very auth they believed they had
/// replaced. An unknown key is an error instead.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    addr: Option<String>,
    root: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    token_file: Option<PathBuf>,
    username: Option<String>,
    password_file: Option<PathBuf>,
    /// `"shared-secret"` (default) or `"accounts"` — a top-level key, like the
    /// credentials it chooses between.
    mode: Option<String>,
    accounts_db: Option<PathBuf>,
    /// `false` to bind no admin socket, a path to move it, `true` for the default one.
    admin_socket: Option<FileAdminSocket>,
    /// Accept this legacy setting so existing configs still load. Warn when it is present.
    webdav: Option<bool>,
    /// Enable `/s3/`; defaults to true.
    s3: Option<bool>,
    max_connections: Option<usize>,
    max_connections_per_client: Option<usize>,
    oidc: Option<FileOidc>,
    #[serde(default)]
    upstream: Vec<FileUpstream>,
    hub: Option<FileHub>,
    gc: Option<FileGc>,
    #[serde(default)]
    flat: Vec<FileFlat>,
    artifacts: Option<FileArtifacts>,
    publish: Option<FilePublish>,
    dist: Option<FileDist>,
    /// `"sharded-v1"`: see [`ServerConfig::require_sharded`].
    store_layout: Option<String>,
}

/// `[dist]`: the listener serving the publication roots read-only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDist {
    addr: Option<String>,
    http_addr: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    url: Option<String>,
    hosts: Option<Vec<FileDistHost>>,
    keys: Option<PathBuf>,
    max_connections: Option<usize>,
    max_connections_per_client: Option<usize>,
    alias: Option<Vec<FileDistAlias>>,
    public: Option<bool>,
}

/// `[[dist.alias]]`: a first path segment answered as a root, or a top directory of one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDistAlias {
    from: String,
    to: String,
}

/// `[dist] hosts`: the roots requests naming a host see.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDistHost {
    name: String,
    roots: Vec<String>,
}

/// `[publish]`: the publication roots of the `[artifacts]` store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePublish {
    #[serde(default)]
    root: Vec<FilePublishRoot>,
}

/// `[[publish.root]]`: a publication root taking writes, and its policies.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePublishRoot {
    name: String,
    #[serde(default)]
    mutable: Vec<String>,
    #[serde(default)]
    ordered: Vec<String>,
    #[serde(default)]
    create_once: Vec<String>,
    #[serde(default)]
    atomic: Vec<String>,
    /// By top directory, a path below one, or `*` for each top directory none names.
    #[serde(default)]
    quota: std::collections::BTreeMap<String, FileQuota>,
    /// `"key"` (the default) or `"anonymous"`: who reads it on the distribution listener.
    access: Option<String>,
    /// Whether the plain HTTP distribution listener serves it too.
    http: Option<bool>,
}

/// A quota: a size such as `"2T"`, or `{ bytes = "2T", entries = 1000000 }`.
#[derive(Deserialize)]
#[serde(untagged)]
enum FileQuota {
    Bytes(FileSize),
    Both(FileQuotaBoth),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileQuotaBoth {
    bytes: Option<FileSize>,
    entries: Option<u64>,
}

impl FileQuota {
    fn quota(self, key: &str) -> Result<crate::artifacts::quota::Quota> {
        let size = |s: FileSize| match s {
            FileSize::Bytes(n) => Ok(n),
            FileSize::Text(t) => crate::flat::parse_size(&t)
                .with_context(|| format!("{key} = {t:?} is not a size such as \"2T\"")),
        };
        Ok(match self {
            FileQuota::Bytes(s) => crate::artifacts::quota::Quota {
                bytes: Some(size(s)?),
                entries: None,
            },
            FileQuota::Both(FileQuotaBoth {
                bytes: None,
                entries: None,
            }) => bail!("{key}: neither bytes nor entries"),
            FileQuota::Both(b) => crate::artifacts::quota::Quota {
                bytes: b.bytes.map(size).transpose()?,
                entries: b.entries,
            },
        })
    }
}

/// `[artifacts] quota`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileQuotas {
    pipeline: Option<FileQuota>,
    project: Option<FileQuota>,
}

impl FilePublishRoot {
    fn policies(self) -> Result<crate::artifacts::policy::PublishRoot> {
        use crate::artifacts::policy::Access;
        let name = self.name;
        let access = match self.access.as_deref() {
            None | Some("key") => Access::Key,
            Some("anonymous") => Access::Anonymous,
            Some(other) => bail!(
                "[[publish.root]] {name:?}: access = {other:?} is neither \"key\" nor \"anonymous\""
            ),
        };
        let http = self.http.unwrap_or(false);
        if http && access != Access::Anonymous {
            bail!("[[publish.root]] {name:?}: plain HTTP serves anonymous roots only");
        }
        let globs = |key: &str, list: Vec<String>| {
            list.iter()
                .map(|g| {
                    crate::artifacts::policy::PathGlob::parse(g)
                        .with_context(|| format!("[[publish.root]] {name:?} {key}"))
                })
                .collect::<Result<Vec<_>>>()
        };
        let root = crate::artifacts::policy::PublishRoot {
            mutable: globs("mutable", self.mutable)?,
            ordered: globs("ordered", self.ordered)?,
            create_once: globs("create_once", self.create_once)?,
            atomic: globs("atomic", self.atomic)?,
            quota: self
                .quota
                .into_iter()
                .map(|(path, q)| {
                    let quota = q.quota(&format!("[[publish.root]] {name:?} quota {path:?}"))?;
                    Ok((path, quota))
                })
                .collect::<Result<_>>()?,
            name: name.clone(),
            access,
            http,
        };
        root.check()
            .with_context(|| format!("[[publish.root]] {name:?}"))?;
        Ok(root)
    }
}

/// `[artifacts]`: a root of its own and a cap are required, since a store with no cap could
/// fill its filesystem.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileArtifacts {
    root: PathBuf,
    cap: FileSize,
    maintenance_keys: Option<PathBuf>,
    quota: Option<FileQuotas>,
    import_from: Option<Vec<PathBuf>>,
    fold: Option<FileFold>,
}

/// `[artifacts.fold]`: published files are folded as they age.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileFold {
    after: Option<String>,
}

/// The default of `[artifacts.fold] after`.
const FOLD_AFTER: Duration = Duration::from_secs(48 * 3600);

impl FileFold {
    fn after(self) -> Result<Duration> {
        let Some(after) = self.after else {
            return Ok(FOLD_AFTER);
        };
        let long_enough = parse_duration(&after).filter(|after| !after.is_zero());
        long_enough.with_context(|| {
            format!(
                "[artifacts.fold] after = {after:?} is refused: use a number above 0 followed by \
                 s, m, h or d, such as \"48h\""
            )
        })
    }
}

/// Parse a duration: a number followed by `s`, `m`, `h` or `d`.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let (at, unit) = s.char_indices().last()?;
    let unit = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return None,
    };
    let n = s[..at].parse::<u64>().ok()?;
    Some(Duration::from_secs(n.checked_mul(unit)?))
}

/// `[artifacts] import_from`, checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportFrom {
    /// The directories an import may read below.
    pub dirs: Vec<PathBuf>,
    /// The config file's directory: none of them may be, hold or lie in it, nor the stores, nor
    /// the accounts db's directory. An import does not descend into them either.
    pub config_dir: PathBuf,
}

impl FileArtifacts {
    fn spec(self, publish: Option<FilePublish>) -> Result<crate::artifacts::ArtifactsSpec> {
        let cap = match self.cap {
            FileSize::Bytes(n) => n,
            FileSize::Text(t) => crate::flat::parse_size(&t)
                .with_context(|| format!("[artifacts] cap = {t:?} is not a size such as \"2T\""))?,
        };
        let publish = publish
            .map(|p| p.root)
            .unwrap_or_default()
            .into_iter()
            .map(FilePublishRoot::policies)
            .collect::<Result<Vec<_>>>()?;
        let mut names: Vec<&str> = publish.iter().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
            bail!("[[publish.root]] {:?} is configured twice", w[0]);
        }
        Ok(crate::artifacts::ArtifactsSpec {
            root: self.root,
            cap,
            publish,
            maintenance_keys: self.maintenance_keys,
            quota: match self.quota {
                Some(q) => crate::artifacts::quota::PipelineQuotas {
                    pipeline: q
                        .pipeline
                        .map(|q| q.quota("[artifacts] quota pipeline"))
                        .transpose()?
                        .unwrap_or_default(),
                    project: q
                        .project
                        .map(|q| q.quota("[artifacts] quota project"))
                        .transpose()?
                        .unwrap_or_default(),
                },
                None => Default::default(),
            },
            dist: None,
            fold_after: self.fold.map(FileFold::after).transpose()?,
        })
    }
}

impl FileDist {
    /// `[dist]` checked against the config around it: the registry's own `addr`, its
    /// certificate pair, and the publication roots.
    fn spec(
        self,
        addr: SocketAddr,
        tls: (&Option<PathBuf>, &Option<PathBuf>),
        roots: &[crate::artifacts::policy::PublishRoot],
    ) -> Result<crate::artifacts::dist::DistSpec> {
        use crate::artifacts::dist::{self, DistSpec, HostSpec};
        use crate::artifacts::policy::Access;
        let dist_addr = parse_addr(self.addr).context("[dist] addr")?;
        let http_addr = parse_addr(self.http_addr).context("[dist] http_addr")?;
        let public = self.public.unwrap_or(false);
        if dist_addr.is_none() && http_addr.is_none() && !public {
            bail!("[dist] serves nowhere: set addr (HTTPS), http_addr or public = true");
        }
        let own_pair = self.tls_cert.is_some() || self.tls_key.is_some();
        let pair = match (self.tls_cert, self.tls_key) {
            (Some(c), Some(k)) => Some((c, k)),
            (None, None) => match tls {
                (Some(c), Some(k)) => Some((c.clone(), k.clone())),
                _ => None,
            },
            _ => bail!("[dist] tls_cert and tls_key must be set together"),
        };
        let tls = match dist_addr {
            Some(_) if pair.is_none() => bail!(
                "[dist] addr serves HTTPS: set tls_cert and tls_key, in [dist] or at the top level"
            ),
            Some(_) => pair,
            None => None,
        };
        let addrs: Vec<SocketAddr> = [Some(addr), dist_addr, http_addr]
            .into_iter()
            .flatten()
            .collect();
        for (i, a) in addrs.iter().enumerate() {
            if addrs[..i].contains(a) {
                bail!(
                    "[dist] addr, http_addr and the registry's addr listen on the same address {a}"
                );
            }
        }
        let names: Vec<&str> = roots.iter().map(|r| r.name.as_str()).collect();
        for reserved in ["c", "icons"] {
            if names.contains(&reserved) {
                bail!(
                    "[dist] cannot serve a root named {reserved:?}: the listener answers that path itself"
                );
            }
        }
        let hosts = match self.hosts {
            None => dist::any_host(),
            Some(hosts) => {
                if hosts.is_empty() {
                    bail!("[dist] hosts is empty: no request would see a root");
                }
                let mut seen = std::collections::HashSet::new();
                let mut out = Vec::new();
                for h in hosts {
                    if !dist::valid_host_name(&h.name) {
                        bail!(
                            "[dist] hosts: {:?} is not *, a lowercase DNS name or an IP address as written canonically",
                            h.name
                        );
                    }
                    if !seen.insert(h.name.clone()) {
                        bail!("[dist] hosts: {:?} is listed twice", h.name);
                    }
                    if h.roots.is_empty() {
                        bail!("[dist] hosts: {:?} sees no root", h.name);
                    }
                    if h.roots.len() > 1 && h.roots.iter().any(|r| r == "*") {
                        bail!("[dist] hosts: {:?} mixes * with root names", h.name);
                    }
                    for r in &h.roots {
                        if r != "*" && !names.contains(&r.as_str()) {
                            bail!("[dist] hosts: root {r:?} is not a [[publish.root]]");
                        }
                    }
                    out.push(HostSpec {
                        name: h.name,
                        roots: h.roots,
                    });
                }
                out
            }
        };
        let url = match self.url {
            None => None,
            Some(_) if dist_addr.is_none() => {
                bail!("[dist] url names the HTTPS listener: set addr")
            }
            Some(u) => Some(dist_url(&u)?),
        };
        let max_connections = self
            .max_connections
            .unwrap_or(dist::DEFAULT_MAX_CONNECTIONS);
        let max_connections_per_client = self
            .max_connections_per_client
            .unwrap_or(dist::DEFAULT_MAX_CONNECTIONS_PER_CLIENT);
        if max_connections == 0 || max_connections_per_client == 0 {
            bail!("[dist] max_connections and max_connections_per_client must be at least 1");
        }
        if max_connections_per_client > max_connections {
            bail!(
                "[dist] max_connections_per_client ({max_connections_per_client}) is above \
                 max_connections ({max_connections})"
            );
        }
        // Not fatal: a configuration on its way somewhere.
        let http_roots = roots.iter().filter(|r| r.http).count();
        if http_addr.is_some() && http_roots == 0 {
            eprintln!("vk-registry: warning: [dist] http_addr is set, but no root has http = true");
        }
        if http_addr.is_none() && http_roots > 0 {
            eprintln!(
                "vk-registry: warning: a [[publish.root]] has http = true, but [dist] sets no http_addr"
            );
        }
        if self.keys.is_none()
            && dist_addr.is_some()
            && roots.iter().any(|r| r.access == Access::Key)
        {
            eprintln!(
                "vk-registry: warning: [dist] sets no keys file: no request on the distribution listener reads a root with access = \"key\""
            );
        }
        let listening = dist_addr.is_some() || http_addr.is_some();
        if !listening
            && (self.alias.is_some()
                || self.keys.is_some()
                || self.max_connections.is_some()
                || self.max_connections_per_client.is_some()
                || own_pair)
        {
            eprintln!(
                "vk-registry: warning: [dist] alias, keys, max_connections and tls_cert/tls_key \
                 apply to the distribution listeners only: set addr or http_addr"
            );
        }
        let aliases = dist_aliases(self.alias.unwrap_or_default(), roots)?;
        Ok(DistSpec {
            addr: dist_addr,
            http_addr,
            tls,
            url,
            hosts,
            keys: self.keys,
            max_connections,
            max_connections_per_client,
            aliases,
            public,
        })
    }
}

/// `[[dist.alias]]`, checked: each `from` a root name no root, other alias or the listener's
/// own paths take; each `to` a configured root, optionally with one top name; at most
/// [`dist::MAX_ALIASES`].
fn dist_aliases(
    aliases: Vec<FileDistAlias>,
    roots: &[crate::artifacts::policy::PublishRoot],
) -> Result<Vec<crate::artifacts::dist::Alias>> {
    use crate::artifacts::dist::{Alias, MAX_ALIASES};
    if aliases.len() > MAX_ALIASES {
        bail!("[[dist.alias]]: at most {MAX_ALIASES}");
    }
    let mut out: Vec<Alias> = Vec::new();
    for a in aliases {
        let named = |n: &str| n.len() <= crate::artifacts::objects::MAX_NAME;
        if !vk_hub_proto::token::valid_root_name(&a.from) || !named(&a.from) {
            bail!("[[dist.alias]] from = {:?} is not a root name", a.from);
        }
        if ["c", "icons"].contains(&a.from.as_str()) {
            bail!(
                "[[dist.alias]] from = {:?}: the listener answers that path itself",
                a.from
            );
        }
        if roots.iter().any(|r| r.name == a.from) {
            bail!("[[dist.alias]] from = {:?} is a [[publish.root]]", a.from);
        }
        if out.iter().any(|o| o.from == a.from) {
            bail!("[[dist.alias]] from = {:?} is configured twice", a.from);
        }
        let (root, top) = match a.to.split_once('/') {
            Some((r, t)) => (r, Some(t)),
            None => (a.to.as_str(), None),
        };
        if !roots.iter().any(|r| r.name == root) {
            bail!(
                "[[dist.alias]] {:?}: to = {:?} names no [[publish.root]]",
                a.from,
                a.to
            );
        }
        if let Some(t) = top
            && (vk_hub_proto::token::publication_repository(root, t).is_none() || !named(t))
        {
            bail!(
                "[[dist.alias]] {:?}: to = {:?} is not <root> or <root>/<top>",
                a.from,
                a.to
            );
        }
        out.push(Alias {
            from: a.from,
            root: root.to_string(),
            top: top.map(str::to_string),
        });
    }
    Ok(out)
}

/// `[dist] url`, checked: `https://host[:port]` and nothing after, one trailing `/` trimmed.
fn dist_url(url: &str) -> Result<String> {
    let trimmed = url.strip_suffix('/').unwrap_or(url);
    let authority = trimmed
        .strip_prefix("https://")
        .with_context(|| format!("[dist] url = {url:?} is not an https:// URL"))?;
    if authority.contains(['/', '?', '#']) {
        bail!("[dist] url = {url:?} has more than a host and a port");
    }
    if crate::artifacts::dist::normal_host(authority).is_none() {
        bail!("[dist] url = {url:?} names no host");
    }
    Ok(trimmed.to_string())
}

/// Reject unknown `[[flat]]` keys so a misspelled `cap` is reported by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileFlat {
    prefix: String,
    cap: FileSize,
    evict_to: Option<f64>,
    #[serde(default)]
    durable: bool,
}

/// A size: a number of bytes, or a string with a binary suffix (`"50G"`).
#[derive(Deserialize)]
#[serde(untagged)]
enum FileSize {
    Bytes(u64),
    Text(String),
}

fn flat_bindings(entries: Vec<FileFlat>) -> Result<Vec<crate::flat::FlatBinding>> {
    let bindings = entries
        .into_iter()
        .map(|f| {
            let cap = match f.cap {
                FileSize::Bytes(n) => n,
                FileSize::Text(t) => crate::flat::parse_size(&t).with_context(|| {
                    format!(
                        "[[flat]] prefix = {:?}: cap = {t:?} is not a size such as \"50G\"",
                        f.prefix
                    )
                })?,
            };
            Ok(crate::flat::FlatBinding {
                prefix: f.prefix,
                cap,
                evict_to: f.evict_to.unwrap_or(crate::flat::DEFAULT_EVICT_TO),
                durable: f.durable,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    crate::flat::check(&bindings)?;
    Ok(bindings)
}

/// The flat stores a config binds in the store it names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlatStores {
    /// Its `[[flat]]` bindings.
    pub own: Vec<crate::flat::FlatBinding>,
    /// Whether `[hub] allow` lists `flat`: those the store's hub last asked for are bound too.
    pub hub: bool,
}

impl FlatStores {
    fn of(own: Vec<FileFlat>, hub: Option<FileHub>) -> Result<FlatStores> {
        Ok(FlatStores {
            own: flat_bindings(own)?,
            hub: hub.is_some_and(|h| {
                h.allow
                    .iter()
                    .any(|a| a == vk_hub_proto::registry::ALLOW_FLAT)
            }),
        })
    }

    /// The bindings in the store open on `root`, whose hub's last valid request is the one
    /// read. Local bindings take precedence.
    pub(crate) fn bindings(self, root: &Arc<vk_fs::Dir>) -> Vec<crate::flat::FlatBinding> {
        if !self.hub {
            return self.own;
        }
        let asked = crate::hub::asked_flat(root);
        crate::hub::flat_bindings(&self.own, true, asked.as_deref()).0
    }
}

/// What `vk-registry gc` sweeps ([`ServerConfig::gc_store_of`]).
#[derive(Clone, Debug, PartialEq)]
pub struct GcStore {
    pub root: PathBuf,
    pub windows: Vec<crate::PrefixWindow>,
    /// Number of config windows skipped for an explicit root.
    pub unapplied: usize,
    pub flat: FlatStores,
    /// The `[artifacts]` store's root, collected too.
    pub artifacts: Option<PathBuf>,
}

impl GcStore {
    fn bare(root: PathBuf) -> Self {
        GcStore {
            root,
            windows: Vec::new(),
            unapplied: 0,
            flat: FlatStores::default(),
            artifacts: None,
        }
    }
}

/// `[gc]`: only its `[[gc.prefix]]` entries, for now.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileGc {
    #[serde(default)]
    prefix: Vec<GcPrefix>,
}

/// `deny_unknown_fields`: a misspelt `allow` would leave the hub steering nothing, or a
/// misspelt `release_keys` updates unchecked, without a word.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileHub {
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    release_keys: Vec<String>,
    require_signed: Option<bool>,
    #[serde(default)]
    allow_downgrade: bool,
    min_retention_days: Option<u64>,
    min_grace_days: Option<u64>,
    #[serde(default)]
    tokens: bool,
    update_drain_minutes: Option<u64>,
}

/// What `admin_socket` accepts: a bool (`false` = bind none, `true` = the default path)
/// or a path. Untagged, and the bool first, so `admin_socket = false` reads as the switch
/// it looks like rather than failing as a path.
#[derive(Deserialize)]
#[serde(untagged)]
enum FileAdminSocket {
    Enabled(bool),
    Path(PathBuf),
}

/// `deny_unknown_fields` for the same reason `FileConfig` has it: this table configures
/// who may sign in, and a key silently dropped for a typo is not a diagnostic anyone gets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileOidc {
    issuer: String,
    client_id: String,
    client_secret_file: PathBuf,
    public_url: String,
}

/// `deny_unknown_fields` here for the same reason as on [`FileConfig`], applied to the
/// same kind of mistake: a misspelt `username`/`password_file` would leave the relay
/// fetching from the upstream unauthenticated rather than say so.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileUpstream {
    /// repo-name prefix selecting this upstream; omitted/empty = catch-all
    #[serde(default)]
    prefix: String,
    url: String,
    username: Option<String>,
    password_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
}

const ACCOUNTS_DIR: &str = "accounts";
const ACCOUNTS_DB: &str = "accounts.db";

/// The accounts db of a server of the store at `root`, when no `accounts_db` names one;
/// [`crate::cachehome::server_dir`] picks its directory. A directory of its own rather than
/// the root itself: `Db::open` requests 0700 when creating it, whereas `Store::new` makes the
/// root with `create_dir_all` and so leaves its mode to the ambient umask — and a root a
/// group member can write to lets them rename the db aside and plant one naming themselves
/// admin, `0600` on the file notwithstanding.
///
/// `into_state` opens the db here, below the directory the store is open on, and the
/// `vk-registry accounts` CLI finds it here.
pub fn default_accounts_db(root: &Path) -> PathBuf {
    crate::cachehome::server_dir(root, ACCOUNTS_DIR).join(ACCOUNTS_DB)
}

/// The admin socket beside an accounts db, in the db's own directory: filesystem access to
/// the socket is then the same access to the db the `vk-registry accounts` CLI has always
/// assumed, and one `0700` covers both wherever [`accounts::Db::open`] was the one that
/// created the directory. It is not where the socket's privacy comes from — see
/// [`admin::bind`](crate::admin::bind) and the peer-uid check on the other side of it — but
/// it is the placement that needs no extra configuration to be right.
pub fn default_admin_socket(accounts_db: &Path) -> PathBuf {
    // `parent()` is `Some("")` for a bare filename and `None` only for `/` and `""`; both
    // land on a socket the cwd resolves, which is where such a db file is too.
    accounts_db
        .parent()
        .unwrap_or(Path::new(""))
        .join(ADMIN_SOCKET)
}

/// The admin socket's name beside the accounts db.
pub(crate) const ADMIN_SOCKET: &str = "admin.sock";

/// Where the server listens when neither a flag nor a config file names an address.
/// Loopback: a store served to the world is a deliberate act, not a default.
pub const DEFAULT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000);

impl ServerConfig {
    /// A plain local registry: no upstreams, no TLS, no auth.
    pub fn local(addr: SocketAddr, root: PathBuf) -> Self {
        ServerConfig {
            addr,
            root,
            root_dir: None,
            artifacts_dir: None,
            upstreams: Vec::new(),
            tls_cert: None,
            tls_key: None,
            token_file: None,
            username: None,
            password_file: None,
            mode: AuthMode::SharedSecret,
            accounts_db: None,
            admin_socket: AdminSocket::Unset,
            oidc: None,
            s3: true,
            max_connections: crate::DEFAULT_MAX_CONNECTIONS,
            max_connections_per_client: crate::DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
            hub: HubSettings::default(),
            gc_prefixes: Vec::new(),
            flat: Vec::new(),
            artifacts: None,
            import: ImportFrom::default(),
            stored_frames: crate::StoredFrames::Local,
            require_sharded: false,
            embedded: false,
            source: None,
        }
    }

    /// [`ServerConfig::local`] serving the store in `root`, a directory its caller opened and
    /// checked, whatever its path names by the time the store opens.
    pub fn local_in(addr: SocketAddr, root: vk_fs::Dir) -> Self {
        let shown = root.shown().to_path_buf();
        ServerConfig {
            root_dir: Some(Arc::new(root)),
            ..Self::local(addr, shown)
        }
    }

    /// [`ServerConfig::local`] with [`crate::StoredFrames::Served`] for network clients.
    pub fn served(addr: SocketAddr, root: PathBuf) -> Self {
        ServerConfig {
            stored_frames: crate::StoredFrames::Served,
            ..Self::local(addr, root)
        }
    }

    /// Resolve the `vk-registry status` root as [`ServerConfig::root_of`] does.
    /// An explicit `root` skips the config and returns no bindings. Otherwise a single
    /// config read supplies `[[flat]]` even if `root` is omitted. When `[hub] allow`
    /// lists `flat`, local bindings take precedence over the hub's last valid request. The
    /// `[artifacts]` store's root comes from that read too.
    pub fn status_store_of(
        config: Option<&Path>,
        root: Option<PathBuf>,
    ) -> Result<(PathBuf, FlatStores, Option<PathBuf>)> {
        let (Some(path), None) = (config, &root) else {
            return Ok((Self::root_of(None, root)?, FlatStores::default(), None));
        };
        let f = read_file(path)?;
        let root = match f.root {
            Some(r) => r,
            None => crate::located_default_root()?,
        };
        let artifacts = f.artifacts.map(|a| a.root);
        Ok((root, FlatStores::of(f.flat, f.hub)?, artifacts))
    }

    /// Resolve the `vk-registry gc` root and flat bindings as
    /// [`ServerConfig::status_store_of`] does, with `[[gc.prefix]]` windows from the same
    /// config read. Validate the windows, flat bindings and separation of the store roots.
    /// An explicit `root` skips the configured policy and artifact store. Read any supplied
    /// config only to count skipped windows.
    pub fn gc_store_of(config: Option<&Path>, root: Option<PathBuf>) -> Result<GcStore> {
        let Some(path) = config else {
            return Ok(GcStore::bare(Self::root_of(None, root)?));
        };
        if let Some(root) = root {
            // Read only to say what is left out: an explicit root never needed the file, so
            // one that does not read leaves nothing to say rather than failing the sweep.
            let unapplied = read_file(path)
                .ok()
                .and_then(|f| f.gc)
                .map_or(0, |g| g.prefix.len());
            return Ok(GcStore {
                unapplied,
                ..GcStore::bare(root)
            });
        }
        let f = read_file(path)?;
        let prefixes = f.gc.map(|g| g.prefix).unwrap_or_default();
        check_gc_prefixes(&prefixes)?;
        let root = match f.root {
            Some(r) => r,
            None => crate::located_default_root()?,
        };
        let flat = FlatStores::of(f.flat, f.hub)?;
        let artifacts = f.artifacts.map(|a| a.root);
        // Check before either sweep. Artifact gc ignores the image store's prefix windows.
        if let Some(a) = &artifacts {
            crate::artifacts::check_roots(&root, a)?;
        }
        Ok(GcStore {
            root,
            windows: prefixes.iter().map(crate::PrefixWindow::from).collect(),
            unapplied: 0,
            flat,
            artifacts,
        })
    }

    /// What a hub managing the registry is told it is, and may do to it.
    pub fn hub_facts(&self) -> crate::hub::Facts {
        use sha2::{Digest, Sha256};
        let mode = match self.mode {
            AuthMode::SharedSecret => "shared-secret",
            AuthMode::Accounts => "accounts",
        };
        let upstreams: Vec<String> = self.upstreams.iter().map(|u| u.prefix.clone()).collect();
        let tls = self.tls_cert.is_some() && self.tls_key.is_some();
        // What would make two registries that should match differ: not paths or secrets.
        // `[hub]` as it read before `tokens`, which follows only when on, so a registry that
        // leaves it off keeps the hash it had.
        let HubSettings {
            allow,
            release_keys,
            require_signed,
            allow_downgrade,
            min_retention_days,
            min_grace_days,
            tokens,
            update_drain_minutes,
        } = &self.hub;
        // Hash an unset floor as the old default of 7, so such a registry keeps its hash, and
        // append a set one apart, so setting it, even to 7, changes the hash.
        let set_floor = *min_retention_days;
        let min_retention_days = set_floor.unwrap_or(7);
        // Keep `webdav=true` in the hash input for registries that used the old default.
        let mut described = format!(
            "{mode} tls={tls} webdav=true upstreams={upstreams:?} max={}/{} hub=HubSettings {{ \
             allow: {allow:?}, release_keys: {release_keys:?}, require_signed: \
             {require_signed:?}, allow_downgrade: {allow_downgrade:?}, min_retention_days: \
             {min_retention_days:?}, min_grace_days: {min_grace_days:?} }}",
            self.max_connections, self.max_connections_per_client
        );
        if *tokens {
            described.push_str(" tokens=true");
        }
        if let Some(d) = set_floor {
            described.push_str(&format!(" min_retention_days={d}"));
        }
        // Only when set, so a registry that leaves it keeps the hash it had.
        if *update_drain_minutes != DEFAULT_UPDATE_DRAIN_MINUTES {
            described.push_str(&format!(" update_drain_minutes={update_drain_minutes}"));
        }
        // Only when set, so a registry with no `[[gc.prefix]]` keeps the hash it had; a window
        // of whole days, in days or hours, is hashed as it was before windows took hours.
        if !self.gc_prefixes.is_empty() {
            let windows: Vec<String> = self
                .gc_prefixes
                .iter()
                .map(|p| match p.retention_hours {
                    h if h.is_multiple_of(24) => format!(
                        "GcPrefix {{ path: {:?}, retention_days: {} }}",
                        p.path,
                        h / 24
                    ),
                    h => format!("GcPrefix {{ path: {:?}, retention_hours: {h} }}", p.path),
                })
                .collect();
            described.push_str(&format!(" gc=[{}]", windows.join(", ")));
        }
        // Only when turned off, so a registry that leaves it on keeps the hash it had.
        if !self.s3 {
            described.push_str(" s3=false");
        }
        // Omit empty bindings to preserve the previous hash. Binding order is immaterial.
        if !self.flat.is_empty() {
            let mut flat = self.flat.clone();
            flat.sort_by(|a, b| a.prefix.cmp(&b.prefix));
            described.push_str(&format!(" flat={flat:?}"));
        }
        // Preserve the hash without `[artifacts]`. Omit the host-specific root.
        if let Some(a) = &self.artifacts {
            described.push_str(&format!(" artifacts.cap={}", a.cap));
            // Added only when set, like the settings below: the hash stays the same without them.
            if let Some(after) = a.fold_after {
                described.push_str(&format!(" artifacts.fold={}s", after.as_secs()));
            }
            if a.quota != Default::default() {
                described.push_str(&format!(" artifacts.quota={:?}", a.quota));
            }
            // Each root's policies as written, roots in name order.
            let mut roots: Vec<String> = a
                .publish
                .iter()
                .map(|r| {
                    let globs = |g: &[crate::artifacts::policy::PathGlob]| {
                        g.iter().map(|g| g.as_str().to_string()).collect::<Vec<_>>()
                    };
                    let mut root = format!(
                        "{:?} mutable={:?} ordered={:?} create_once={:?} atomic={:?}",
                        r.name,
                        globs(&r.mutable),
                        globs(&r.ordered),
                        globs(&r.create_once),
                        globs(&r.atomic)
                    );
                    // Only when set, so a root without quotas keeps the hash it had.
                    if !r.quota.is_empty() {
                        root.push_str(&format!(" quota={:?}", r.quota));
                    }
                    // Only when not the default, so a root that says nothing keeps it too.
                    if r.access == crate::artifacts::policy::Access::Anonymous {
                        root.push_str(" access=anonymous");
                    }
                    if r.http {
                        root.push_str(" http=true");
                    }
                    root
                })
                .collect();
            if !roots.is_empty() {
                roots.sort();
                described.push_str(&format!(" publish=[{}]", roots.join(", ")));
            }
            // Only when set; hosts in name order, each one's roots sorted. Its paths (the
            // keys file, the certificate) are this host's own, left out.
            if let Some(d) = &a.dist {
                let mut hosts: Vec<(String, Vec<String>)> = d
                    .hosts
                    .iter()
                    .map(|h| {
                        let mut roots = h.roots.clone();
                        roots.sort();
                        (h.name.clone(), roots)
                    })
                    .collect();
                hosts.sort();
                let addr = |a: Option<SocketAddr>| a.map_or(String::new(), |a| a.to_string());
                described.push_str(&format!(
                    " dist={}/{} hosts={hosts:?} url={:?} keys={} max={}/{}",
                    addr(d.addr),
                    addr(d.http_addr),
                    d.url,
                    d.keys.is_some(),
                    d.max_connections,
                    d.max_connections_per_client
                ));
                if d.public {
                    described.push_str(" public");
                }
                // Only when set, in `from` order.
                if !d.aliases.is_empty() {
                    let mut aliases = d.aliases.clone();
                    aliases.sort_by(|x, y| x.from.cmp(&y.from));
                    described.push_str(&format!(" aliases={aliases:?}"));
                }
            }
            // Only when set; its paths are this host's own, left out.
            if !self.import.dirs.is_empty() {
                described.push_str(" import=true");
            }
        }
        crate::hub::Facts {
            listen: self.addr.to_string(),
            tls,
            mode,
            s3: self.s3,
            upstreams,
            max_connections: self.max_connections,
            settings: self.hub.clone(),
            gc_prefixes: self.gc_prefixes.clone(),
            flat: self.flat.clone(),
            config: self.source.clone(),
            config_hash: vk_hub_proto::to_hex(&Sha256::digest(described.as_bytes()))[..16]
                .to_string(),
        }
    }

    /// `[hub] allow` names only what a hub can ask, and its release keys parse.
    fn check_hub(&self) -> Result<()> {
        use vk_hub_proto::registry::{
            ALLOW_DELETE, ALLOW_FLAT, ALLOW_GC, ALLOW_READ_ONLY, ALLOW_UPDATE,
        };
        let known = [
            ALLOW_READ_ONLY,
            ALLOW_GC,
            ALLOW_UPDATE,
            ALLOW_FLAT,
            ALLOW_DELETE,
        ];
        for what in &self.hub.allow {
            if !known.contains(&what.as_str()) {
                bail!(
                    "[hub] allow: {what:?} is not something the hub asks; expected \
                     {ALLOW_READ_ONLY}, {ALLOW_GC}, {ALLOW_UPDATE}, {ALLOW_FLAT} or {ALLOW_DELETE}"
                );
            }
        }
        self.hub.release_policy()?;
        if !(1..=MAX_UPDATE_DRAIN_MINUTES).contains(&self.hub.update_drain_minutes) {
            bail!(
                "[hub] update_drain_minutes = {}: 1 to {MAX_UPDATE_DRAIN_MINUTES}",
                self.hub.update_drain_minutes
            );
        }
        Ok(())
    }

    /// The store root alone, for the commands that operate on a store without serving it
    /// (`status`, `gc`). The root is resolved in [`ServerConfig::load`]'s order — an
    /// explicit `--root` first (for the CLI, the flag or `VK_REGISTRY_ROOT`), then
    /// the config file's, then the shared default — so a store configured for the server is
    /// the one they report on and sweep, instead of a default store the server never touches.
    /// Only the root is taken: a file whose `addr`/TLS/auth keys `serve` would reject still
    /// answers where the store is. Looking up the default does not migrate it.
    pub fn root_of(config: Option<&Path>, root: Option<PathBuf>) -> Result<PathBuf> {
        if let Some(r) = root {
            return Ok(r);
        }
        if let Some(path) = config
            && let Some(r) = read_file(path)?.root
        {
            return Ok(r);
        }
        crate::located_default_root()
    }

    /// Where the accounts db lives, resolved the same way [`ServerConfig::into_state`]
    /// would: an explicit `--accounts-db` first, then the config file's, else
    /// [`default_accounts_db`] under the resolved store root. For the `vk-registry
    /// accounts` CLI, which reads that db directly rather than through a running
    /// server — this is how it finds the same one `serve` would open.
    pub fn accounts_db_of(
        config: Option<&Path>,
        root: Option<PathBuf>,
        accounts_db: Option<PathBuf>,
    ) -> Result<PathBuf> {
        if let Some(p) = accounts_db {
            return Ok(p);
        }
        if let Some(path) = config
            && let Some(p) = read_file(path)?.accounts_db
        {
            return Ok(p);
        }
        Ok(default_accounts_db(&Self::root_of(config, root)?))
    }

    /// Where the admin socket of a server holding `accounts_db` is: an explicit
    /// `--admin-socket` overrides everything, otherwise the config file's `admin_socket`,
    /// else [`default_admin_socket`] beside `accounts_db` — which is what
    /// [`ServerConfig::resolved_admin_socket`] binds for the server. `None` when the file
    /// turns it off, and `None` outside accounts mode, where `serve` binds none whatever
    /// else the file says. (There is no server-side `--admin-socket`; that arm is a CLI
    /// override with nothing to mirror.)
    ///
    /// For the `vk-registry accounts` CLI. It takes the db already resolved — the same
    /// [`ServerConfig::accounts_db_of`] path it would open directly — rather than resolving
    /// one of its own, so the socket it dials cannot end up belonging to a different db than
    /// the one it would have read. A path it returns is where a socket *would* be; whether
    /// one is listening there is what connecting to it answers.
    pub fn admin_socket_of(
        config: Option<&Path>,
        accounts_db: &Path,
        admin_socket: Option<PathBuf>,
    ) -> Result<Option<PathBuf>> {
        if let Some(p) = admin_socket {
            return Ok(Some(p));
        }
        if let Some(path) = config {
            let f = read_file(path)?;
            // `serve` binds none outside accounts mode whatever else the file says, so a
            // CLI that resolved one here would probe a path nothing can ever answer at.
            if f.mode.as_deref() != Some("accounts") {
                return Ok(None);
            }
            match f.admin_socket {
                Some(FileAdminSocket::Enabled(false)) => return Ok(None),
                Some(FileAdminSocket::Path(p)) => return Ok(Some(p)),
                None | Some(FileAdminSocket::Enabled(true)) => {}
            }
        }
        Ok(Some(default_admin_socket(accounts_db)))
    }

    /// The accounts db this configuration's `serve` opens. The one resolution of it, because
    /// the admin socket sits beside the db the server actually holds — two copies of this
    /// rule could drift apart and put the socket next to a db nobody opened.
    pub fn resolved_accounts_db(&self) -> PathBuf {
        self.accounts_db
            .clone()
            .unwrap_or_else(|| default_accounts_db(&self.root))
    }

    /// The socket this configuration's `serve` binds: `None` outside accounts mode (there
    /// are no accounts to administer) and `None` when the operator turned it off.
    pub fn resolved_admin_socket(&self) -> Option<PathBuf> {
        if self.mode != AuthMode::Accounts {
            return None;
        }
        match &self.admin_socket {
            AdminSocket::Off => None,
            AdminSocket::Unset | AdminSocket::Default => {
                Some(default_admin_socket(&self.resolved_accounts_db()))
            }
            AdminSocket::At(p) => Some(p.clone()),
        }
    }

    /// The stores that a `serve` config file describes, for `vk-registry fold` and `unfold`. The
    /// first result is the image store's root, which the artifact store must stay apart from. The
    /// second is the artifact store: its root, its cap, and the age at which files are folded. All
    /// other settings are left out.
    pub(crate) fn fold_store_of(path: &Path) -> Result<(PathBuf, crate::artifacts::ArtifactsSpec)> {
        let f = read_file(path)?;
        let image = match f.root {
            Some(r) => r,
            None => crate::located_default_root()?,
        };
        let Some(artifacts) = f.artifacts else {
            bail!("{} has no [artifacts] store", path.display());
        };
        let spec = artifacts.spec(None)?;
        let spec = crate::artifacts::ArtifactsSpec {
            root: spec.root,
            cap: spec.cap,
            fold_after: spec.fold_after,
            ..Default::default()
        };
        Ok((image, spec))
    }

    /// What a `serve` config file states, for whoever has to describe the server it will
    /// start without starting one — `install-service`, building a unit around it. `None`
    /// where the file says nothing, so a caller can tell a setting it named from a default
    /// standing in for it, which [`ServerConfig::load`] deliberately cannot.
    ///
    /// One read, so an address and a store taken from the same file are taken from the same
    /// contents of it.
    pub fn file_view(path: &Path) -> Result<FileView> {
        let f = read_file(path)?;
        Ok(FileView {
            addr: parse_addr(f.addr)?,
            root: f.root,
            // Both keys, the pair `build_tls` insists on: a half-configured one is `serve`'s
            // error to raise, not this caller's.
            tls: f.tls_cert.is_some() && f.tls_key.is_some(),
            artifacts: f.artifacts.map(|a| a.root),
            dist_ports: f
                .dist
                .map(|d| {
                    [d.addr, d.http_addr]
                        .into_iter()
                        .flatten()
                        .filter_map(|a| a.parse::<SocketAddr>().ok().map(|a| a.port()))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Load from a TOML file. An explicitly passed `addr`/`root` outranks the file's; the
    /// address falls back to [`DEFAULT_ADDR`] and the store root to the shared default when
    /// neither names one.
    pub fn load(path: &Path, addr: Option<SocketAddr>, root: Option<PathBuf>) -> Result<Self> {
        let mut f = read_file(path)?;
        if f.webdav.is_some() {
            eprintln!("{}", webdav_ignored(path));
        }
        // Parsed even when a flag outranks it: a typo in the key is worth an error rather
        // than silence, and the caller may have passed no flag on the next run.
        let file_addr = parse_addr(f.addr)?;
        let addr = addr.or(file_addr).unwrap_or(DEFAULT_ADDR);
        let source = Source {
            file: path.to_path_buf(),
            root: root.clone(),
        };
        let root = match root.or(f.root) {
            Some(r) => r,
            None => crate::default_root()?,
        };
        let upstreams = f
            .upstream
            .into_iter()
            .map(|u| UpstreamSpec {
                prefix: u.prefix,
                url: u.url.trim_end_matches('/').to_string(),
                username: u.username,
                password_file: u.password_file,
                ca_file: u.ca_file,
            })
            .collect();
        let mode = match f.mode.as_deref() {
            None | Some("shared-secret") => AuthMode::SharedSecret,
            Some("accounts") => AuthMode::Accounts,
            Some(other) => {
                bail!("unknown auth mode {other:?} (expected \"shared-secret\" or \"accounts\")")
            }
        };
        let import_from = f.artifacts.as_mut().and_then(|a| a.import_from.take());
        let artifacts = match (f.artifacts, f.publish, f.dist) {
            (Some(a), publish, dist) => {
                let mut spec = a.spec(publish)?;
                if let Some(d) = dist {
                    spec.dist = Some(d.spec(addr, (&f.tls_cert, &f.tls_key), &spec.publish)?);
                }
                Some(spec)
            }
            (None, Some(_), _) => {
                bail!("[[publish.root]] needs the [artifacts] store it publishes from")
            }
            (None, None, Some(_)) => bail!("[dist] needs the [artifacts] store it serves"),
            (None, None, None) => None,
        };
        let cfg = ServerConfig {
            addr,
            root,
            root_dir: None,
            artifacts_dir: None,
            upstreams,
            tls_cert: f.tls_cert,
            tls_key: f.tls_key,
            token_file: f.token_file,
            username: f.username,
            password_file: f.password_file,
            mode,
            accounts_db: f.accounts_db,
            admin_socket: match f.admin_socket {
                None => AdminSocket::Unset,
                Some(FileAdminSocket::Enabled(true)) => AdminSocket::Default,
                Some(FileAdminSocket::Enabled(false)) => AdminSocket::Off,
                Some(FileAdminSocket::Path(p)) => AdminSocket::At(p),
            },
            oidc: f.oidc.map(|o| OidcSpec {
                issuer: o.issuer,
                client_id: o.client_id,
                client_secret_file: o.client_secret_file,
                public_url: o.public_url,
            }),
            s3: f.s3.unwrap_or(true),
            max_connections: f.max_connections.unwrap_or(crate::DEFAULT_MAX_CONNECTIONS),
            max_connections_per_client: f
                .max_connections_per_client
                .unwrap_or(crate::DEFAULT_MAX_CONNECTIONS_PER_CLIENT),
            hub: f.hub.map_or_else(HubSettings::default, |h| HubSettings {
                allow: h.allow,
                release_keys: h.release_keys,
                require_signed: h.require_signed,
                allow_downgrade: h.allow_downgrade,
                min_retention_days: h.min_retention_days,
                min_grace_days: h.min_grace_days.unwrap_or(crate::DEFAULT_GC_GRACE_DAYS),
                tokens: h.tokens,
                update_drain_minutes: h
                    .update_drain_minutes
                    .unwrap_or(DEFAULT_UPDATE_DRAIN_MINUTES),
            }),
            gc_prefixes: f.gc.map(|g| g.prefix).unwrap_or_default(),
            flat: flat_bindings(f.flat)?,
            artifacts,
            import: ImportFrom::default(),
            // A registry with a config file is taken to serve other hosts.
            stored_frames: crate::StoredFrames::Served,
            require_sharded: match f.store_layout.as_deref() {
                None => false,
                Some(crate::layout::SHARDED_V1) => true,
                Some(other) => bail!(
                    "{}: unknown store_layout {other:?} (expected \"{}\")",
                    path.display(),
                    crate::layout::SHARDED_V1
                ),
            },
            embedded: false,
            source: Some(source),
        };
        cfg.check_connection_limits()?;
        cfg.check_hub()?;
        check_gc_prefixes(&cfg.gc_prefixes)?;
        // Also here, not only in `build_auth`: `load` is where a file becomes a config, so
        // a contradictory file is refused by parsing it at all, not only by the path that
        // goes on to build the auth scheme. The serve path does both, so no message an
        // operator sees moves — what it buys is a file settled by `load` alone, as the
        // help examples' test does.
        cfg.check_auth_exclusions()?;
        let mut cfg = cfg;
        if let Some(from) = import_from {
            cfg.import = cfg.import_from(path, from)?;
        }
        Ok(cfg)
    }

    /// `[artifacts] import_from` checked: each entry absolute, normal and an existing
    /// directory, apart from the image and artifact stores, the directory of the config file
    /// `path` and the accounts db's — as written, resolved, and by filesystem identity.
    fn import_from(&self, path: &Path, from: Vec<PathBuf>) -> Result<ImportFrom> {
        let Some(a) = &self.artifacts else {
            bail!("[artifacts] import_from needs the [artifacts] store");
        };
        let config_dir = std::path::absolute(path)
            .with_context(|| path.display().to_string())?
            .parent()
            .map(Path::to_path_buf)
            .context("the config file is in no directory")?;
        let mut protected = vec![
            ("the image store", self.root.clone()),
            ("the artifact store", a.root.clone()),
            ("the config file's directory", config_dir.clone()),
        ];
        if self.mode == AuthMode::Accounts
            && let Some(dir) = self.resolved_accounts_db().parent()
        {
            protected.push(("the accounts db's directory", dir.to_path_buf()));
        }
        for dir in &from {
            let normal = dir.is_absolute()
                && dir
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
                && !dir.as_os_str().as_encoded_bytes().ends_with(b"/");
            if !normal || dir == Path::new("/") {
                bail!(
                    "[artifacts] import_from {}: not an absolute, normal directory path",
                    dir.display()
                );
            }
            if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
                bail!("[artifacts] import_from {}: not a directory", dir.display());
            }
            for (what, other) in &protected {
                crate::artifacts::check_apart_from(dir, other).with_context(|| {
                    format!(
                        "[artifacts] import_from {} overlaps {what} at {}",
                        dir.display(),
                        other.display()
                    )
                })?;
            }
        }
        Ok(ImportFrom {
            dirs: from,
            config_dir,
        })
    }

    /// Reject zero caps, which serve no clients, and a per-client cap above the total,
    /// which adds no limit and is likely a typo.
    fn check_connection_limits(&self) -> Result<()> {
        if self.max_connections == 0 || self.max_connections_per_client == 0 {
            bail!("max_connections and max_connections_per_client must be at least 1");
        }
        if self.max_connections_per_client > self.max_connections {
            bail!(
                "max_connections_per_client ({}) is above max_connections ({})",
                self.max_connections_per_client,
                self.max_connections
            );
        }
        Ok(())
    }

    /// The auth keys that cannot be combined, refused before anything they name is read —
    /// so this is also what a config file can be checked against without the files, the
    /// store, or a listening socket existing.
    ///
    /// Every case is a silent auth *downgrade* if it is allowed through: a server that
    /// ignores half of what the operator configured is a server authenticating callers
    /// some other way than they believe.
    fn check_auth_exclusions(&self) -> Result<()> {
        if self.token_file.is_some() && self.username.as_ref().is_some_and(|u| !u.is_empty()) {
            bail!(
                "configure either token_file or username/password_file for client auth, not both"
            );
        }
        if self.mode == AuthMode::Accounts
            && (self.token_file.is_some()
                || self.password_file.is_some()
                || self.username.as_ref().is_some_and(|u| !u.is_empty()))
        {
            bail!(
                "mode = \"accounts\" is mutually exclusive with \
                 token_file/username/password_file — configure accounts_db instead"
            );
        }
        if self.mode == AuthMode::SharedSecret && self.oidc.is_some() {
            // The mirror image of the refusal above: silently ignoring a table the
            // operator wrote is how a server ends up in the mode they meant to replace.
            bail!("an [oidc] table needs mode = \"accounts\"; it is ignored otherwise");
        }
        // The more dangerous direction: nothing reads `accounts_db` in shared-secret mode,
        // so a file that configures one with `mode` forgotten would start wide open — the
        // same silent downgrade `deny_unknown_fields` exists to prevent, reached through a
        // key spelt right.
        if self.accounts_db.is_some() && self.mode != AuthMode::Accounts {
            bail!("accounts_db is set but mode is not \"accounts\", so it would be ignored");
        }
        // Same reasoning, one step milder: there is nothing to administer without an
        // accounts db, so a file that names the socket with `mode` forgotten has an
        // operator expecting a channel that would never be bound.
        if self.admin_socket != AdminSocket::Unset && self.mode != AuthMode::Accounts {
            bail!("admin_socket is set but mode is not \"accounts\", so it would be ignored");
        }
        Ok(())
    }

    /// Auth over plain HTTP on a routable address would put the bearer token / Basic
    /// password (or, in accounts mode, a session cookie / API key) on the wire in
    /// cleartext; refuse it rather than silently expose creds, and likewise an upstream
    /// password the relay would send over plain HTTP. Split out of
    /// [`ServerConfig::into_state`] for the same reason as [`Self::check_auth_exclusions`]:
    /// a config file can then be held to it without a store or a listening socket.
    fn check_no_cleartext_creds(&self) -> Result<()> {
        // The same condition `build_auth` selects a scheme on, without reading the files
        // it names — so no caller has to restate it to ask this question.
        let creds_in_play = self.token_file.is_some()
            || self.username.as_ref().is_some_and(|u| !u.is_empty())
            || self.mode == AuthMode::Accounts;
        if creds_in_play && self.tls_cert.is_none() && !self.addr.ip().is_loopback() {
            bail!(
                "client auth is enabled without TLS on non-loopback address {} — credentials \
                 would be sent in cleartext; set tls_cert/tls_key or bind a loopback address",
                self.addr
            );
        }
        // The relay sends passwords to token realms and bearer tokens to upstreams;
        // both require HTTPS outside loopback. Match the relay's credential check
        // without reading the password file.
        for u in &self.upstreams {
            let has_creds =
                u.username.as_ref().is_some_and(|n| !n.is_empty()) && u.password_file.is_some();
            if has_creds && !u.url.starts_with("https://") && !is_local_url(&u.url) {
                bail!(
                    "upstream {}: refusing to send its password over plain HTTP; use https:// \
                     (with ca_file for a private CA)",
                    u.url
                );
            }
        }
        Ok(())
    }

    /// Build the TLS acceptor from the configured cert/key, or `None` for plain HTTP.
    /// The two must be set together.
    pub fn build_tls(&self) -> Result<Option<TlsAcceptor>> {
        let (cert, key) = match (&self.tls_cert, &self.tls_key) {
            (Some(c), Some(k)) => (c, k),
            (None, None) => return Ok(None),
            _ => bail!("tls_cert and tls_key must be set together"),
        };
        tls_acceptor(cert, key).map(Some)
    }

    /// The `[oidc]` table, resolved and checked, or `None` in shared-secret mode. Every
    /// endpoint the login flow uses comes out of the provider's discovery document, and
    /// the issuer is what says which document to trust — so it is checked here, before
    /// anything is opened or created.
    fn resolve_oidc(&self) -> Result<Option<OidcConfig>> {
        if self.mode == AuthMode::SharedSecret {
            // An `[oidc]` table here is refused by `check_auth_exclusions`, so shared-secret
            // mode simply has no provider.
            return Ok(None);
        }
        let spec = self
            .oidc
            .as_ref()
            .context("mode = \"accounts\" requires an [oidc] table naming the login provider")?;
        for (what, url) in [("issuer", &spec.issuer), ("public_url", &spec.public_url)] {
            // Both end up in a URL this server fetches or hands a browser as a `Location`,
            // and the issuer is also the identity namespace `validate_identity` refuses
            // control characters in — so they are checked here, at startup, rather than
            // failing as a 502 at the first login. `vk-oidc` holds the endpoints a
            // discovery document names to the first two.
            vk_oidc::check_base_url(&format!("[oidc] {what}"), url)?;
        }
        if spec.client_id.is_empty() {
            bail!("[oidc] client_id may not be empty");
        }
        let client_secret = vk_oidc::read_client_secret(&spec.client_secret_file, |file| {
            crate::warn_if_file_mode(
                file,
                &spec.client_secret_file,
                0o077,
                "OIDC client secret",
                "it is group/world-accessible — restrict it to 0600",
            )
        })?;
        Ok(Some(OidcConfig {
            issuer: spec.issuer.trim_end_matches('/').to_string(),
            client_id: spec.client_id.clone(),
            client_secret,
            public_url: spec.public_url.trim_end_matches('/').to_string(),
        }))
    }

    /// The client-auth scheme: a bearer token file takes precedence, else Basic from a
    /// username + password file, else open. `mode = "accounts"` replaces this scheme
    /// entirely (see `route`'s auth gate), so it is an error to also configure one.
    fn build_auth(&self) -> Result<Auth> {
        // Also checked at `load`, and still checked here: a `ServerConfig` can be built
        // in code as well as parsed, and this is the point where ignoring one of these
        // keys would actually happen.
        self.check_auth_exclusions()?;
        if let Some(tf) = &self.token_file {
            let token = std::fs::read_to_string(tf)
                .with_context(|| format!("reading {}", tf.display()))?
                .trim()
                .to_string();
            if token.is_empty() {
                bail!("token file {} is empty", tf.display());
            }
            self.check_not_a_hub_token(&token, tf)?;
            return Ok(Auth::Bearer { token });
        }
        if let Some(user) = self.username.as_ref().filter(|u| !u.is_empty()) {
            let pf = self
                .password_file
                .as_ref()
                .context("username set but no password_file")?;
            let pass = std::fs::read_to_string(pf)
                .with_context(|| format!("reading {}", pf.display()))?
                .trim_end()
                .to_string();
            self.check_not_a_hub_token(&pass, pf)?;
            return Ok(Auth::Basic {
                user: user.clone(),
                pass,
            });
        }
        Ok(Auth::None)
    }

    /// With `[hub] tokens = true`, reject shared secrets starting with `vkt_`:
    /// they would be mistaken for hub tokens and fail every request.
    fn check_not_a_hub_token(&self, secret: &str, file: &Path) -> Result<()> {
        if self.hub.tokens && secret.starts_with(vk_hub_proto::token::TOKEN_PREFIX) {
            bail!(
                "{}: a shared secret starting with {:?} would be taken for a hub token \
                 under [hub] tokens = true; choose another",
                file.display(),
                vk_hub_proto::token::TOKEN_PREFIX
            );
        }
        Ok(())
    }

    /// Build the shared runtime state: open the store, build each upstream's HTTP client
    /// (reading its password file), the lock manager, and the auth scheme (or the
    /// accounts db + the OIDC client, in `mode = "accounts"`). TLS is set separately by
    /// the serve path.
    ///
    /// Nothing here touches the network: the OIDC provider is discovered lazily, at the
    /// first login, so a provider that is briefly unreachable cannot stop a server whose
    /// `/v2/` clients never touch OIDC from starting at all.
    pub fn into_state(self) -> Result<ServerState> {
        self.build_state(false)
    }

    /// [`ServerConfig::into_state`] for a server not serving yet, whose flat stores evict
    /// nothing in the background until [`Store::background_evictions_ask`].
    pub(crate) fn into_waiting_state(self) -> Result<ServerState> {
        self.build_state(true)
    }

    fn build_state(self, waits: bool) -> Result<ServerState> {
        let auth = self.build_auth()?;
        self.check_no_cleartext_creds()?;
        // Everything the config can be wrong about is settled before anything is created:
        // a server that is going to refuse to start should not leave a db file behind.
        let oidc_cfg = self.resolve_oidc()?;
        // `Store::new` first: the store owns the root, so it is the one that gets to
        // create it — `Db::open` would otherwise bring it into being as a side effect of
        // making room for the db file under it.
        // Before either store is opened, which makes a new one sharded but leaves one from
        // before as it is.
        if self.require_sharded {
            let roots = std::iter::once((&self.root, self.root_dir.as_ref()))
                .chain((self.artifacts.iter()).map(|a| (&a.root, self.artifacts_dir.as_ref())));
            for (root, open) in roots {
                let opened = match open {
                    Some(dir) => dir.try_clone(),
                    None => vk_fs::Dir::open(root),
                };
                let dir = match opened {
                    // None yet: a new store is sharded.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    r => r.with_context(|| format!("opening {}", root.display()))?,
                };
                crate::layout::check_sharded(&dir).context("store_layout = \"sharded-v1\"")?;
            }
        }
        let store = match self.root_dir {
            Some(dir) => Store::new_in(dir)?,
            None => Store::new(self.root)?,
        };
        let store = Arc::new(store.with_stored_frames(self.stored_frames));
        if waits {
            store.background_evictions_wait();
        }
        // Again as opened: a store made unsharded meanwhile is refused all the same.
        let unsharded = |root: &Path| {
            anyhow::anyhow!("{} is an unsharded store", root.display())
                .context("store_layout = \"sharded-v1\"")
        };
        if self.require_sharded && !store.is_sharded() {
            return Err(unsharded(store.root.shown()));
        }
        crate::layout::note_unsharded(&store, self.embedded);
        store.set_prefix_windows(
            self.gc_prefixes
                .iter()
                .map(crate::PrefixWindow::from)
                .collect(),
        );
        if !self.flat.is_empty() {
            store.bind_flat(self.flat, crate::flat::Use::Serve)?;
        }
        if let Some(spec) = &self.artifacts {
            let artifacts = match self.artifacts_dir {
                Some(dir) => crate::artifacts::Artifacts::open_in(spec, &store.root, dir),
                None => crate::artifacts::Artifacts::open_beside(spec, &store.root),
            }
            .context("opening the [artifacts] store")?;
            if self.require_sharded && !artifacts.is_sharded() {
                return Err(unsharded(artifacts.root()));
            }
            crate::layout::note_unsharded(artifacts.store(), self.embedded);
            store.bind_artifacts(Arc::new(artifacts))?;
        }

        // `resolve_oidc` yields `Some` exactly in accounts mode, so it selects the arm as
        // well as supplying the provider.
        let auth = match oidc_cfg {
            None => crate::Authenticator::Shared(auth),
            Some(cfg) => crate::Authenticator::Accounts {
                db: Arc::new(match &self.accounts_db {
                    Some(path) => match store.configured(path, true) {
                        Ok(Some(at)) => accounts::Db::open_at(at)?.configured_as(path),
                        Ok(None) => accounts::Db::open(path)?,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("opening the directory of accounts_db {}", path.display())
                            });
                        }
                    },
                    None => {
                        let state = crate::cachehome::ServerDir::of(&store.root, ACCOUNTS_DIR);
                        let dir = state
                            .create()
                            .with_context(|| format!("creating {}", state.path().display()))?;
                        accounts::Db::open_at(Arc::new(dir).hold(ACCOUNTS_DB.as_ref()))?
                    }
                }),
                oidc: Arc::new(OidcClient::new(cfg)),
            },
        };
        let upstreams = self
            .upstreams
            .into_iter()
            .map(UpstreamSpec::build)
            .collect::<Result<Vec<_>>>()?;
        Ok(ServerState {
            store,
            upstreams,
            locks: LockManager::new(),
            auth,
            tls: None,
            s3: self.s3,
            tokens: Default::default(),
            handover: Default::default(),
        })
    }
}

fn webdav_ignored(path: &Path) -> String {
    format!(
        "vk-registry: WARNING: {}: `webdav` is ignored and will be refused by a later release: \
         the WebDAV view (/dav/) was removed. Plain files are served at /files/, sccache's cache \
         at /s3/ (`s3 = false` turns that off). Remove the key.",
        path.display()
    )
}

/// How long a relay waits to connect to an upstream.
const UPSTREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a relay waits for the next bytes of an upstream response.
const UPSTREAM_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

impl UpstreamSpec {
    fn build(self) -> Result<Upstream> {
        let mut b = reqwest::Client::builder();
        if let Some(ca) = &self.ca_file {
            let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
            b = b.add_root_certificate(
                reqwest::Certificate::from_pem(&pem).context("parsing an upstream CA")?,
            );
        }
        // The read timeout restarts on every read, so a slow but moving blob transfer is not
        // cut off; manifest and token requests also get a total deadline (see `relay`).
        let client = b
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .read_timeout(UPSTREAM_READ_TIMEOUT)
            .build()
            .context("building an upstream HTTP client")?;
        let password = match &self.password_file {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .with_context(|| format!("reading {}", p.display()))?
                    .trim_end()
                    .to_string(),
            ),
            None => None,
        };
        Ok(Upstream {
            prefix: self.prefix,
            base: self.url,
            username: self.username.filter(|u| !u.is_empty()),
            password,
            client,
        })
    }
}

/// The `addr` key of a config file, parsed. Shared by [`ServerConfig::load`] and
/// [`ServerConfig::file_view`], so a bad address reads the same whichever asks.
fn parse_addr(addr: Option<String>) -> Result<Option<SocketAddr>> {
    addr.map(|a| a.parse().with_context(|| format!("parsing addr {a:?}")))
        .transpose()
}

/// Each `[[gc.prefix]]` names a repository prefix, once, with a window of an hour or more.
fn check_gc_prefixes(prefixes: &[GcPrefix]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for p in prefixes {
        if !vk_hub_proto::token::valid_prefix(&p.path) {
            bail!(
                "[[gc.prefix]] path = {:?} is not a repository prefix (lowercase \
                 components, not under files/ or held/)",
                p.path
            );
        }
        if p.retention_hours == 0 {
            bail!("[[gc.prefix]] path = {:?} has a retention of 0", p.path);
        }
        if !seen.insert(p.path.as_str()) {
            bail!("[[gc.prefix]] path = {:?} is listed twice", p.path);
        }
    }
    Ok(())
}

/// Read + parse a config file, named in the error whichever way it fails. Shared by
/// [`ServerConfig::load`] and [`ServerConfig::root_of`], so `serve` and the store commands
/// read the same file the same way.
fn read_file(path: &Path) -> Result<FileConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

pub(crate) use vk_oidc::is_local_url;

/// A TLS acceptor serving the certificate chain at `cert` with the key at `key`: HTTP/1.1,
/// no client certificate.
pub fn tls_acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let mut sc = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building the TLS server config")?;
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(sc)))
}

fn load_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let mut r =
        BufReader::new(File::open(path).with_context(|| format!("opening {}", path.display()))?);
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_reader_iter(&mut r)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading certificates from {}", path.display()))
}

fn load_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    crate::warn_if_file_mode(
        &file,
        path,
        0o077,
        "TLS private key",
        "it is group/world-accessible — restrict it to 0600",
    );
    let mut r = BufReader::new(file);
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut r)
        .with_context(|| format!("reading a private key from {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay never sends an upstream's password in clear past loopback.
    #[test]
    fn an_upstream_password_needs_https_off_loopback() {
        let check = |url: &str, username: &str, password: bool| {
            let mut cfg = ServerConfig::local(DEFAULT_ADDR, PathBuf::from("/nonexistent"));
            cfg.upstreams.push(UpstreamSpec {
                prefix: String::new(),
                url: url.to_string(),
                username: Some(username.to_string()),
                password_file: password.then(|| PathBuf::from("/nonexistent/pw")),
                ca_file: None,
            });
            cfg.check_no_cleartext_creds()
        };
        assert!(check("http://registry.example", "robot", true).is_err());
        assert!(check("https://registry.example", "robot", true).is_ok());
        assert!(check("http://127.0.0.1:5000", "robot", true).is_ok());
        assert!(check("http://registry.example", "robot", false).is_ok());
        // No username: the relay sends nothing, so there is nothing to protect.
        assert!(check("http://registry.example", "", true).is_ok());
    }

    /// What a config file states, for a unit built around it: the address and store it
    /// names, and whether it turns TLS on. `None` where it says nothing, which is the part
    /// `load` cannot report — it substitutes the shared default and the caller can no longer
    /// tell the two apart.
    #[test]
    fn a_file_view_reports_what_the_file_states_and_what_it_leaves_open() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };

        let tls = write(
            "tls.toml",
            "addr = \"0.0.0.0:443\"\ntls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\n",
        );
        let v = ServerConfig::file_view(&tls).unwrap();
        assert_eq!(v.addr, Some("0.0.0.0:443".parse().unwrap()));
        assert_eq!(v.root, None);
        assert!(v.tls);
        // and it agrees with the address `serve` itself will listen on
        assert_eq!(
            ServerConfig::load(&tls, None, None).unwrap().addr,
            v.addr.unwrap()
        );

        // a file that states neither: the view says so, where `load` would hand back the
        // built-in address and the shared default store as if the file had named them
        let bare = write("bare.toml", "username = \"ci\"\n");
        let v = ServerConfig::file_view(&bare).unwrap();
        assert_eq!((v.addr, v.root, v.tls), (None, None, false));
        assert_eq!(
            ServerConfig::load(&bare, None, None).unwrap().addr,
            DEFAULT_ADDR
        );

        // one TLS key without the other is not TLS here: `serve` is what refuses the pair,
        // so describing a unit must not be the thing that fails on it
        let half = write("half.toml", "tls_cert = \"/c.pem\"\n");
        assert!(!ServerConfig::file_view(&half).unwrap().tls);
        assert!(
            ServerConfig::load(&half, None, None)
                .unwrap()
                .build_tls()
                .is_err()
        );

        // an unreadable file is an error, not an empty view
        assert!(ServerConfig::file_view(&dir.join("absent.toml")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stored_frames_follow_who_reads_the_store() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-frames-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bare = dir.join("bare.toml");
        std::fs::write(&bare, "username = \"ci\"\n").unwrap();
        assert_eq!(
            ServerConfig::load(&bare, None, None).unwrap().stored_frames,
            crate::StoredFrames::Served
        );
        assert_eq!(
            ServerConfig::served(DEFAULT_ADDR, "/s".into()).stored_frames,
            crate::StoredFrames::Served
        );
        assert_eq!(
            ServerConfig::local(DEFAULT_ADDR, "/s".into()).stored_frames,
            crate::StoredFrames::Local
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An address passed on the command line outranks the config file's, the order
    /// `--root` already followed: the file is the standing configuration, a flag is this
    /// run's override of it.
    #[test]
    fn an_explicit_addr_outranks_the_config_file() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-addr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };
        let flag: SocketAddr = "127.0.0.1:6000".parse().unwrap();

        let named = write("named.toml", "addr = \"0.0.0.0:443\"\n");
        assert_eq!(
            ServerConfig::load(&named, Some(flag), None).unwrap().addr,
            flag
        );
        // and the file still supplies it for the run that passes no flag
        assert_eq!(
            ServerConfig::load(&named, None, None).unwrap().addr,
            "0.0.0.0:443".parse::<SocketAddr>().unwrap()
        );

        // neither names one: the built-in default
        let bare = write("bare.toml", "username = \"ci\"\n");
        assert_eq!(
            ServerConfig::load(&bare, None, None).unwrap().addr,
            DEFAULT_ADDR
        );

        // an unparseable `addr` is an error even on the run whose flag outranks it, so a
        // typo in the file surfaces instead of waiting for the run that relies on it
        let bad = write("bad.toml", "addr = \"h:t:t:p\"\n");
        assert!(ServerConfig::load(&bad, Some(flag), None).is_err());
        assert!(ServerConfig::load(&bad, None, None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `vk-registry accounts` CLI opens whatever this resolves, so it has to resolve
    /// what `into_state` opens — otherwise the CLI reports truthfully about a file the
    /// server never touches. Same flag-then-file-then-default order as `root_of`.
    #[test]
    fn accounts_db_of_resolves_the_db_a_server_would_open() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-adb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // an explicit path wins over everything
        let path = dir.join("registry.toml");
        std::fs::write(
            &path,
            "root = \"/srv/store\"\naccounts_db = \"/srv/file.db\"\n",
        )
        .unwrap();
        assert_eq!(
            ServerConfig::accounts_db_of(
                Some(&path),
                Some(PathBuf::from("/flag")),
                Some(PathBuf::from("/explicit.db"))
            )
            .unwrap(),
            PathBuf::from("/explicit.db")
        );
        // then the file's
        assert_eq!(
            ServerConfig::accounts_db_of(Some(&path), None, None).unwrap(),
            PathBuf::from("/srv/file.db")
        );
        // then the default under the resolved root, which is what `into_state` opens
        let bare = dir.join("bare.toml");
        std::fs::write(&bare, "root = \"/srv/store\"\n").unwrap();
        assert_eq!(
            ServerConfig::accounts_db_of(Some(&bare), None, None).unwrap(),
            default_accounts_db(Path::new("/srv/store"))
        );
        assert_eq!(
            ServerConfig::accounts_db_of(None, Some(dir.join("s")), None).unwrap(),
            default_accounts_db(&dir.join("s"))
        );

        // and it agrees with the path a real `into_state` opens, not just with itself
        let secret = dir.join("oidc-secret");
        std::fs::write(&secret, "s3cr3t\n").unwrap();
        let root = dir.join("store");
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), root.clone());
        cfg.mode = AuthMode::Accounts;
        cfg.oidc = Some(OidcSpec {
            issuer: "https://login.example.com".to_string(),
            client_id: "vk-registry".to_string(),
            client_secret_file: secret,
            public_url: "https://registry.internal".to_string(),
        });
        drop(cfg.into_state().expect("a valid accounts config starts"));
        let resolved = ServerConfig::accounts_db_of(None, Some(root), None).unwrap();
        assert!(
            resolved.is_file(),
            "the CLI must find the db `serve` created: {}",
            resolved.display()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The CLI dials whatever this resolves, so it has to resolve what `serve` binds —
    /// including the off switch, since a CLI that kept probing a socket nobody binds would
    /// report a missing server rather than falling back to the db.
    #[test]
    fn admin_socket_of_resolves_the_socket_a_server_would_bind() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };
        // The db resolved the way the CLI would, then the socket beside it — the pairing
        // the signature exists to keep.
        let sock_of = |cfg: Option<&Path>, over: Option<PathBuf>| {
            let db = ServerConfig::accounts_db_of(cfg, None, None).unwrap();
            ServerConfig::admin_socket_of(cfg, &db, over).unwrap()
        };

        // an explicit path wins over everything, including a file that turns it off
        let off = write("off.toml", "mode = \"accounts\"\nadmin_socket = false\n");
        assert_eq!(
            sock_of(Some(&off), Some(PathBuf::from("/explicit.sock"))),
            Some(PathBuf::from("/explicit.sock"))
        );
        assert_eq!(sock_of(Some(&off), None), None, "the file's off switch");

        let named = write(
            "named.toml",
            "mode = \"accounts\"\nadmin_socket = \"/run/vkr/admin.sock\"\n",
        );
        assert_eq!(
            sock_of(Some(&named), None),
            Some(PathBuf::from("/run/vkr/admin.sock"))
        );

        // else beside the accounts db, wherever that resolved from
        let bare = write("bare.toml", "mode = \"accounts\"\nroot = \"/srv/store\"\n");
        assert_eq!(
            sock_of(Some(&bare), None),
            Some(default_admin_socket(&default_accounts_db(Path::new(
                "/srv/store"
            ))))
        );
        // An explicit accounts db carries the socket with it: the CLI that would have opened
        // *that* file has to dial the server holding it, not one beside a default root.
        let elsewhere = dir.join("elsewhere").join("a.db");
        assert_eq!(
            ServerConfig::admin_socket_of(None, &elsewhere, None).unwrap(),
            Some(default_admin_socket(&elsewhere))
        );

        // Shared-secret mode binds none whatever the file says about the socket, so a CLI
        // must not resolve a path it would then probe forever.
        let shared = write("shared.toml", "password_file = \"/etc/vkr.pw\"\n");
        assert_eq!(sock_of(Some(&shared), None), None, "no accounts, no socket");
        let shared_on = write(
            "shared-on.toml",
            "password_file = \"/etc/vkr.pw\"\nadmin_socket = true\n",
        );
        assert_eq!(sock_of(Some(&shared_on), None), None, "even asked for");

        let moved = write(
            "moved.toml",
            "mode = \"accounts\"\naccounts_db = \"/srv/elsewhere/a.db\"\n",
        );
        assert_eq!(
            sock_of(Some(&moved), None),
            Some(PathBuf::from("/srv/elsewhere/admin.sock")),
            "the socket follows the db, not the root"
        );

        // and the config a `serve` runs from agrees with all of that
        let cfg = |body: &str| ServerConfig::load(&write("s.toml", body), None, None).unwrap();
        let accounts = "mode = \"accounts\"\nroot = \"/srv/store\"\n\
                        [oidc]\nissuer = \"https://i\"\nclient_id = \"c\"\n\
                        client_secret_file = \"/s\"\npublic_url = \"https://p\"\n";
        assert_eq!(
            cfg(accounts).resolved_admin_socket(),
            sock_of(Some(&bare), None)
        );
        assert_eq!(
            cfg(&format!("admin_socket = false\n{accounts}")).resolved_admin_socket(),
            None
        );
        // Shared-secret mode has no accounts to administer, so it binds nothing at all…
        assert_eq!(
            ServerConfig::local(
                "127.0.0.1:5000".parse().unwrap(),
                PathBuf::from("/srv/store")
            )
            .resolved_admin_socket(),
            None
        );
        // …and a file that configures the socket without that mode is refused rather than
        // ignored, as `accounts_db` already is.
        let orphan = write("orphan.toml", "admin_socket = \"/run/a.sock\"\n");
        let err = match ServerConfig::load(&orphan, None, None) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("admin_socket without accounts mode must be refused"),
        };
        assert!(err.contains("admin_socket"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store root `status`/`gc` resolve, in the order `serve` resolves it: an explicit
    /// `--root` first, then the config file's, then the shared default. The file is what
    /// used to be skipped — leaving those two commands on a default store the server never
    /// touches.
    #[test]
    fn root_of_prefers_the_flag_then_the_file() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("registry.toml");
        std::fs::write(&path, "root = \"/srv/store\"\n").unwrap();

        assert_eq!(
            ServerConfig::root_of(Some(&path), Some(PathBuf::from("/flag"))).unwrap(),
            PathBuf::from("/flag")
        );
        assert_eq!(
            ServerConfig::root_of(Some(&path), None).unwrap(),
            PathBuf::from("/srv/store")
        );
        // a file that sets no root falls through to the default, as it does for `serve`
        let bare = dir.join("bare.toml");
        std::fs::write(&bare, "addr = \"127.0.0.1:5001\"\n").unwrap();
        assert_eq!(
            ServerConfig::root_of(Some(&bare), None).unwrap(),
            crate::located_default_root().unwrap()
        );
        assert_eq!(
            ServerConfig::load(&bare, None, None).unwrap().root,
            ServerConfig::root_of(Some(&bare), None).unwrap()
        );
        assert_eq!(
            ServerConfig::root_of(None, None).unwrap(),
            crate::located_default_root().unwrap()
        );
        // and a config file that is not there is an error, not a silent default
        assert!(ServerConfig::root_of(Some(&dir.join("absent.toml")), None).is_err());

        // The same file resolves the same root through `serve`'s own loader, with and
        // without the flag: the two must not drift into sweeping different stores.
        assert_eq!(
            ServerConfig::load(&path, None, None).unwrap().root,
            ServerConfig::root_of(Some(&path), None).unwrap()
        );
        assert_eq!(
            ServerConfig::load(&path, None, Some(PathBuf::from("/flag")))
                .unwrap()
                .root,
            ServerConfig::root_of(Some(&path), Some(PathBuf::from("/flag"))).unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The auth model is chosen by one key, so each way of getting that key wrong has to
    /// be an error rather than a quiet fall back to shared-secret auth.
    #[test]
    fn the_auth_mode_is_parsed_and_every_wrong_way_to_write_it_is_an_error() {
        let dir = crate::testtmp::root().join("regserve-mode");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };

        // the default, and the one alternative
        let bare = write("bare.toml", "root = \"/srv/reg\"\n");
        assert_eq!(
            ServerConfig::load(&bare, None, None).unwrap().mode,
            AuthMode::SharedSecret
        );
        let accounts = write(
            "accounts.toml",
            "root = \"/srv/reg\"\nmode = \"accounts\"\n",
        );
        let cfg = ServerConfig::load(&accounts, None, None).unwrap();
        assert_eq!(cfg.mode, AuthMode::Accounts);
        // and the db defaults to a directory of its own under the store it guards
        assert_eq!(cfg.accounts_db, None);

        // an unknown mode names the two that exist rather than picking one
        let load_err = |p: &Path| {
            ServerConfig::load(p, None, None)
                .map(|_| ())
                .unwrap_err()
                .to_string()
        };
        let bad = write("bad.toml", "mode = \"oidc\"\n");
        let err = load_err(&bad);
        assert!(err.contains("unknown auth mode"), "{err}");

        // the shape `DESIGN.md` used to suggest: a table, not a top-level key. Dropping it
        // silently would start the server in the mode the operator meant to replace.
        let table = write("table.toml", "[auth]\nmode = \"accounts\"\n");
        assert!(!load_err(&table).is_empty());
        let typo = write("typo.toml", "moed = \"accounts\"\n");
        assert!(!load_err(&typo).is_empty());
        // a key spelt right but unread: nothing consumes `accounts_db` in shared-secret
        // mode, so a file that sets one with `mode` forgotten would serve wide open
        let orphan = write("orphan.toml", "accounts_db = \"/srv/reg/a.db\"\n");
        let err = load_err(&orphan);
        assert!(err.contains("mode is not"), "{err}");
    }

    /// A key the file spells wrong is a key the server does not apply, and every key here
    /// is about how it authenticates — so it has to be an error rather than a default.
    #[test]
    fn a_config_file_key_that_is_not_recognised_is_an_error() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-strict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load_err = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None).map(|_| ()).unwrap_err()
        };

        // a misspelt top-level credential would otherwise serve the store wide open
        assert!(
            !load_err("typo.toml", "tokenfile = \"/etc/t\"\n")
                .to_string()
                .is_empty()
        );
        // and one inside [[upstream]] would relay unauthenticated
        assert!(
            !load_err(
                "upstream.toml",
                "[[upstream]]\nurl = \"https://example\"\nusrname = \"ci\"\n",
            )
            .to_string()
            .is_empty()
        );
        // the keys it does know still load
        let good = dir.join("good.toml");
        std::fs::write(
            &good,
            "root = \"/srv/reg\"\ntoken_file = \"/etc/t\"\n\n[[upstream]]\nurl = \"https://example\"\n",
        )
        .unwrap();
        let cfg = ServerConfig::load(&good, None, None).unwrap();
        assert_eq!(cfg.token_file, Some(PathBuf::from("/etc/t")));
        assert_eq!(cfg.upstreams.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The connection caps default when unset, are taken from the file when set, and a cap
    /// that would serve no one or that caps nothing is refused.
    #[test]
    fn connection_caps_are_read_and_checked() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };

        let cfg = load("bare.toml", "root = \"/srv/reg\"\n").unwrap();
        assert_eq!(cfg.max_connections, crate::DEFAULT_MAX_CONNECTIONS);
        assert_eq!(
            cfg.max_connections_per_client,
            crate::DEFAULT_MAX_CONNECTIONS_PER_CLIENT
        );
        let cfg = load(
            "set.toml",
            "max_connections = 10000\nmax_connections_per_client = 2500\n",
        )
        .unwrap();
        assert_eq!(
            (cfg.max_connections, cfg.max_connections_per_client),
            (10000, 2500)
        );

        let err = load("zero.toml", "max_connections_per_client = 0\n")
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("at least 1"), "{err:#}");
        let err = load("above.toml", "max_connections = 100\n")
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("above max_connections"), "{err:#}");
        assert!(load("negative.toml", "max_connections = -1\n").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A temp dir of its own (two tests must not share one: the accounts db is
    /// single-writer and they run in parallel) holding a valid client-secret file, plus
    /// the fixtures every accounts-mode case needs.
    fn accounts_fixture(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vk-regserve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("oidc-secret");
        std::fs::write(&secret, "s3cr3t\n").unwrap();
        (dir, secret)
    }

    fn oidc_spec(secret: &Path) -> OidcSpec {
        OidcSpec {
            issuer: "https://login.example.com".to_string(),
            client_id: "vk-registry".to_string(),
            client_secret_file: secret.to_path_buf(),
            public_url: "https://registry.internal".to_string(),
        }
    }

    fn accounts_cfg(addr: &str, root: PathBuf) -> ServerConfig {
        let mut c = ServerConfig::local(addr.parse().unwrap(), root);
        c.mode = AuthMode::Accounts;
        c
    }

    fn err_of(c: ServerConfig) -> String {
        c.into_state().map(|_| ()).unwrap_err().to_string()
    }

    /// `[oidc]` is the only login path accounts mode has, so a table that would put a
    /// credential on the wire, name something that is not a base URL, or authenticate as
    /// nobody is refused at startup rather than at the first login.
    #[test]
    fn a_bad_oidc_table_is_refused_at_startup() {
        let (dir, secret) = accounts_fixture("oidcbad");
        let root = dir.join("store");
        let spec = || oidc_spec(&secret);
        let with = |o: OidcSpec| {
            let mut cfg = accounts_cfg("127.0.0.1:5000", root.clone());
            cfg.oidc = Some(o);
            err_of(cfg)
        };

        // an IdP reached over plain HTTP off-loopback: the client secret and the session
        // cookie would both go out in the clear
        let err = with(OidcSpec {
            issuer: "http://login.example.com".to_string(),
            ..spec()
        });
        assert!(err.contains("must be https"), "{err}");

        // a base URL carrying a query or fragment: every endpoint is built by appending
        // to it, so it has to be a base and nothing more
        for bad in [
            "https://login.example.com/?tenant=a",
            "https://login.example.com/#x",
        ] {
            let err = with(OidcSpec {
                issuer: bad.to_string(),
                ..spec()
            });
            assert!(err.contains("base URL"), "{bad}: {err}");
        }

        // control characters: a `Location` header would refuse them at the first login,
        // and the issuer is also the identity namespace
        let err = with(OidcSpec {
            public_url: "https://registry.internal\r\nX: y".to_string(),
            ..spec()
        });
        assert!(err.contains("control characters"), "{err}");

        // no client_id to authenticate as
        let err = with(OidcSpec {
            client_id: String::new(),
            ..spec()
        });
        assert!(err.contains("client_id"), "{err}");

        // an empty secret file, and one far too large to be a secret at all
        std::fs::write(&secret, "\n").unwrap();
        let err = with(spec());
        assert!(err.contains("is empty"), "{err}");
        std::fs::write(
            &secret,
            "x".repeat(vk_oidc::MAX_CLIENT_SECRET_LEN as usize + 1),
        )
        .unwrap();
        let err = with(spec());
        assert!(err.contains("not a client secret"), "{err}");

        // and none of the refusals created the store
        assert!(!root.exists(), "a config that cannot start creates nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An accounts db is where the config names it: a change is not lost when only another path
    /// of the store it is in leads elsewhere.
    #[test]
    fn a_change_of_an_accounts_db_is_looked_for_where_it_is_configured() {
        let (dir, secret) = accounts_fixture("adbat");
        for (named, lost) in [("a", false), ("active", true)] {
            let dir = dir.join(format!("by-{named}"));
            let (store, active) = (dir.join("a"), dir.join("active"));
            std::fs::create_dir_all(&store).unwrap();
            std::os::unix::fs::symlink(&store, &active).unwrap();
            let mut cfg = accounts_cfg("127.0.0.1:5000", active.clone());
            cfg.oidc = Some(oidc_spec(&secret));
            cfg.accounts_db = Some(dir.join(named).join("accounts/accounts.db"));
            let state = cfg.into_state().unwrap();
            state.handover.serve();
            assert!(!state.change_lost(crate::handover::Changed::Accounts));
            std::fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&dir, &active).unwrap();
            assert_eq!(
                state.change_lost(crate::handover::Changed::Accounts),
                lost,
                "{named}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Accounts mode replaces the shared secret rather than layering on it, it carries
    /// credentials, and it needs an IdP to issue them — so every guard that mode implies
    /// has to hold, and none of them may leave a half-built store behind.
    #[test]
    fn accounts_mode_refuses_a_shared_secret_cleartext_and_a_bad_idp() {
        let (dir, secret) = accounts_fixture("amode");
        let spec = || oidc_spec(&secret);

        // a shared secret beside it
        let mut cfg = accounts_cfg("127.0.0.1:5000", dir.join("store"));
        cfg.token_file = Some(PathBuf::from("/etc/vk-registry/token"));
        let err = cfg.build_auth().map(|_| ()).unwrap_err().to_string();
        assert!(err.contains("mutually exclusive"), "{err}");

        // credentials in cleartext on a routable address
        let mut cfg = accounts_cfg("0.0.0.0:5000", dir.join("store"));
        cfg.oidc = Some(spec());
        let err = err_of(cfg);
        assert!(err.contains("cleartext"), "{err}");

        // no IdP at all — and the refusal leaves nothing behind
        let root = dir.join("store");
        let err = err_of(accounts_cfg("127.0.0.1:5000", root.clone()));
        assert!(err.contains("[oidc]"), "{err}");
        assert!(
            !root.exists(),
            "a config that cannot start must not create the store"
        );

        // an [oidc] table under the mode that cannot use it
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), root.clone());
        cfg.oidc = Some(spec());
        let err = err_of(cfg);
        assert!(err.contains("needs mode"), "{err}");

        // an admin socket under the mode that binds none — every spelling of it, since a
        // `true` silently ignored while `false` refused would be the confusing pair
        for stated in [
            AdminSocket::Default,
            AdminSocket::Off,
            AdminSocket::At(PathBuf::from("/run/vkr/admin.sock")),
        ] {
            let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), root.clone());
            cfg.admin_socket = stated.clone();
            let err = err_of(cfg);
            assert!(err.contains("admin_socket is set"), "{stated:?}: {err}");
        }

        // and configured correctly it starts, with the db in a directory of its own under
        // the store — no network, because discovery is deferred to the first login
        let mut cfg = accounts_cfg("127.0.0.1:5000", root.clone());
        cfg.oidc = Some(spec());
        let state = cfg.into_state().expect("a valid accounts config starts");
        assert!(matches!(state.auth, crate::Authenticator::Accounts { .. }));
        assert!(root.join("accounts").join("accounts.db").exists());
        // that directory is `Db::open`'s to make, at 0700 whatever the umask, rather than
        // the store root whose mode the umask decides
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join("accounts"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "the accounts dir: {mode:o}");
        }
        drop(state);

        // and a configured path is honoured instead
        let elsewhere = dir.join("elsewhere").join("ours.db");
        let mut cfg = accounts_cfg("127.0.0.1:5000", dir.join("store-two"));
        cfg.oidc = Some(spec());
        cfg.accounts_db = Some(elsewhere.clone());
        drop(
            cfg.into_state()
                .expect("a configured accounts_db is honoured"),
        );
        assert!(elsewhere.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[hub]` sets no retention floor and a 1-day grace floor by default, a file may raise
    /// them, and the hub's windows are held to them and refused at 0.
    #[test]
    fn hub_gc_floors_default_and_are_held_to() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-floors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hub = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None).unwrap().hub
        };
        let default = hub("[hub]\nallow = [\"gc\"]\n");
        assert_eq!(
            (default.min_retention_days, default.min_grace_days),
            (None, 1)
        );
        assert_eq!(hub(""), HubSettings::default());
        default.check_gc(1, 1).unwrap();
        assert!(default.check_gc(0, 1).is_err());
        assert!(default.check_gc(7, 0).is_err());

        let raised = hub("[hub]\nmin_retention_days = 30\nmin_grace_days = 3\n");
        assert!(raised.check_gc(29, 3).is_err());
        assert!(raised.check_gc(30, 2).is_err());
        // A zero grace floor still requires at least one day of grace.
        let lowered = hub("[hub]\nmin_grace_days = 0\n");
        lowered.check_gc(1, 1).unwrap();
        assert!(lowered.check_gc(1, 0).is_err());
        let policy = |every_secs| GcPolicy {
            every_secs,
            retention_days: 30,
            grace_days: 3,
        };
        raised.check_gc_policy(&policy(3600)).unwrap();
        assert!(raised.check_gc_policy(&policy(0)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[[gc.prefix]]` takes repository prefixes, each once, with a window of an hour or more,
    /// in days or in hours;
    /// `[hub] tokens` defaults off.
    #[test]
    fn gc_prefixes_and_hub_tokens_load() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcpfx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let cfg = load(
            "[hub]\ntokens = true\n\n[[gc.prefix]]\npath = \"ci-pipeline\"\nretention_days = 2\n",
        )
        .unwrap();
        assert!(cfg.hub.tokens);
        assert_eq!(
            cfg.gc_prefixes,
            vec![GcPrefix {
                path: "ci-pipeline".into(),
                retention_hours: 48
            }]
        );
        assert!(!load("").unwrap().hub.tokens);
        assert_eq!(
            load("[[gc.prefix]]\npath = \"ci\"\nretention_hours = 6\n")
                .unwrap()
                .gc_prefixes,
            vec![GcPrefix {
                path: "ci".into(),
                retention_hours: 6
            }]
        );
        for bad in [
            "[[gc.prefix]]\npath = \"a\"\n",
            "[[gc.prefix]]\npath = \"a\"\nretention_days = 1\nretention_hours = 6\n",
            "[[gc.prefix]]\npath = \"a\"\nretention_hours = 0\n",
            "[[gc.prefix]]\npath = \"Bad\"\nretention_days = 2\n",
            "[[gc.prefix]]\npath = \"files/x\"\nretention_days = 2\n",
            "[[gc.prefix]]\npath = \"a\"\nretention_days = 0\n",
            "[[gc.prefix]]\npath = \"a\"\nretention_days = 1\n[[gc.prefix]]\npath = \"a\"\nretention_days = 2\n",
            "[[gc.prefix]]\npath = \"a\"\nretention_days = 1\nnope = 1\n",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Check prefix validation, both cap formats, and the explicit-root override.
    /// Binding order does not affect the hash, and empty bindings preserve the old hash.
    #[test]
    fn flat_bindings_load() {
        use crate::flat::FlatBinding;
        let dir = std::env::temp_dir().join(format!("vk-regserve-flat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.toml");
        let load = |body: &str| {
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let two = "[[flat]]\nprefix = \"sccache\"\ncap = \"50G\"\n\n\
                   [[flat]]\nprefix = \"dev/cc\"\ncap = 1024\nevict_to = 0.5\ndurable = true\n";
        let cfg = load(two).unwrap();
        assert_eq!(
            cfg.flat,
            vec![
                FlatBinding::new("sccache", 50 << 30),
                FlatBinding {
                    evict_to: 0.5,
                    durable: true,
                    ..FlatBinding::new("dev/cc", 1024)
                }
            ]
        );
        assert_eq!(
            ServerConfig::status_store_of(Some(&p), None).unwrap().1.own,
            cfg.flat,
            "the store the config names"
        );
        assert_eq!(
            ServerConfig::gc_store_of(Some(&p), None).unwrap().flat.own,
            cfg.flat
        );
        assert_eq!(
            ServerConfig::status_store_of(Some(&p), Some(dir.clone())).unwrap(),
            (dir.clone(), FlatStores::default(), None)
        );
        assert_eq!(
            ServerConfig::gc_store_of(Some(&p), Some(dir.clone()))
                .unwrap()
                .flat,
            FlatStores::default()
        );
        let hash = cfg.hub_facts().config_hash;
        assert_ne!(hash, "e3609a2059e9c15e");
        let swapped = "[[flat]]\nprefix = \"dev/cc\"\ncap = 1024\nevict_to = 0.5\n\
                       durable = true\n\n[[flat]]\nprefix = \"sccache\"\ncap = \"50G\"\n";
        assert_eq!(load(swapped).unwrap().hub_facts().config_hash, hash);
        assert_eq!(
            load("").unwrap().hub_facts().config_hash,
            "e3609a2059e9c15e"
        );
        for bad in [
            "[[flat]]\nprefix = \"sccache\"\n",
            "[[flat]]\nprefix = \"sccache\"\ncap = \"lots\"\n",
            "[[flat]]\nprefix = \"sccache\"\ncap = 0\n",
            "[[flat]]\nprefix = \"sha256\"\ncap = 1\n",
            "[[flat]]\nprefix = \"Bad\"\ncap = 1\n",
            "[[flat]]\nprefix = \"a\"\ncap = 1\nevict_to = 2.0\n",
            "[[flat]]\nprefix = \"a\"\ncap = 1\nnope = 1\n",
            "[[flat]]\nprefix = \"a\"\ncap = 1\n[[flat]]\nprefix = \"a/b\"\ncap = 1\n",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Load the sandbox example from `docs/artifact-import.md` with a store and TLS paths.
    #[test]
    fn the_sandbox_example_loads() {
        let doc = include_str!("../../docs/artifact-import.md");
        let example = doc
            .split("```toml\n")
            .find_map(|b| b.strip_prefix("# registry\n"))
            .and_then(|b| b.split("```").next())
            .expect("the registry's sandbox example");
        let dir = crate::testtmp::root().join("config-sandbox-example");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("registry.toml");
        let tls = format!(
            "root = {:?}\ntls_cert = {:?}\ntls_key = {:?}\n",
            dir.join("store"),
            dir.join("cert.pem"),
            dir.join("key.pem")
        );
        std::fs::write(&p, tls + example).unwrap();
        let cfg = ServerConfig::load(&p, None, None).unwrap();
        let a = cfg.artifacts.as_ref().unwrap();
        assert_eq!(a.publish[0].name, "sandbox");
        assert!(a.dist.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[[dist.alias]]` names a free first segment and a configured root or top; it enters
    /// the hash only when set.
    #[test]
    fn dist_aliases_are_checked() {
        let dir = crate::testtmp::root().join("config-dist-alias");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.toml");
        let load = |aliases: &str| {
            std::fs::write(
                &p,
                format!(
                    "root = {:?}\n[artifacts]\nroot = {:?}\ncap = 1\n\
                     [[publish.root]]\nname = \"tools\"\naccess = \"anonymous\"\nhttp = true\n\
                     [[publish.root]]\nname = \"upload\"\n\
                     [dist]\nhttp_addr = \"127.0.0.1:0\"\n{aliases}",
                    dir.join("store"),
                    dir.join("artifacts")
                ),
            )
            .unwrap();
            ServerConfig::load(&p, None, None)
        };
        let alias =
            |from: &str, to: &str| format!("[[dist.alias]]\nfrom = {from:?}\nto = {to:?}\n");
        let cfg = load(&(alias("java", "tools/java") + &alias("packages", "upload"))).unwrap();
        let d = cfg.artifacts.as_ref().unwrap().dist.as_ref().unwrap();
        assert_eq!(d.aliases.len(), 2);
        assert_eq!(
            (d.aliases[0].root.as_str(), d.aliases[0].top.as_deref()),
            ("tools", Some("java"))
        );
        let none = load("").unwrap();
        assert_ne!(none.hub_facts().config_hash, cfg.hub_facts().config_hash);
        let swapped = load(&(alias("packages", "upload") + &alias("java", "tools/java"))).unwrap();
        assert_eq!(swapped.hub_facts().config_hash, cfg.hub_facts().config_hash);
        let many: String = (0..=crate::artifacts::dist::MAX_ALIASES)
            .map(|i| alias(&format!("a{i}"), "tools"))
            .collect();
        for bad in [
            alias("tools", "upload"),
            alias("c", "tools"),
            alias("icons", "tools"),
            alias("Java", "tools"),
            alias("ja/va", "tools"),
            alias("java", "nope"),
            alias("java", "tools/"),
            alias("java", "tools/a/b"),
            alias("java", "tools") + &alias("java", "upload"),
            "[[dist.alias]]\nfrom = \"java\"\n".to_string(),
            "[[dist.alias]]\nfrom = \"java\"\nto = \"tools\"\nnope = 1\n".to_string(),
            many,
        ] {
            assert!(load(&bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `import_from` names existing absolute directories apart from the stores and the
    /// config's directory, and enters the hash only when set.
    #[test]
    fn import_from_is_checked() {
        let dir = crate::testtmp::root().join("config-import-from");
        let _ = std::fs::remove_dir_all(&dir);
        let etc = dir.join("etc");
        let (store, artifacts, import) =
            (dir.join("store"), dir.join("artifacts"), dir.join("import"));
        for d in [&etc, &store, &artifacts, &import, &import.join("sub")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&store, dir.join("link")).unwrap();
        let p = etc.join("c.toml");
        let load = |from: Option<&str>| {
            let mut body =
                format!("root = {store:?}\n[artifacts]\nroot = {artifacts:?}\ncap = 1\n");
            if let Some(f) = from {
                body.push_str(&format!("import_from = [{f}]\n"));
            }
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let q = |p: &Path| format!("{:?}", p.display().to_string());
        let cfg = load(Some(&q(&import))).unwrap();
        assert_eq!(cfg.import.dirs, std::slice::from_ref(&import));
        assert_eq!(cfg.import.config_dir, etc);
        let off = load(None).unwrap();
        assert!(off.import.dirs.is_empty());
        assert_ne!(off.hub_facts().config_hash, cfg.hub_facts().config_hash);
        let elsewhere = load(Some(&q(&import.join("sub")))).unwrap();
        assert_eq!(
            elsewhere.hub_facts().config_hash,
            cfg.hub_facts().config_hash
        );
        for bad in [
            "\"relative\"".to_string(),
            q(&import.join("../import")),
            q(&dir.join("missing")),
            format!("\"{}/\"", import.display()),
            q(&store),
            q(&store.join("blobs")),
            q(&dir),
            q(&artifacts),
            q(&etc),
            q(&dir.join("link")),
            "\"/\"".to_string(),
        ] {
            assert!(load(Some(&bad)).is_err(), "{bad}");
        }
        std::fs::write(&p, format!("root = {store:?}\n")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `store_layout = "sharded-v1"` serves only sharded stores, or new ones, which are; one
    /// from before shards, the image store or the artifact store, is refused before either
    /// is opened.
    #[test]
    fn a_store_layout_asserts_both_stores_are_sharded() {
        let dir = crate::testtmp::root().join("config-store-layout");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.toml");
        let load = |store: &Path, artifacts: &Path, layout: &str| {
            std::fs::write(
                &p,
                format!(
                    "root = {store:?}
store_layout = {layout:?}
                     [artifacts]
root = {artifacts:?}
cap = 1
"
                ),
            )
            .unwrap();
            ServerConfig::load(&p, None, None)
        };
        let err = load(&dir.join("s"), &dir.join("a"), "sharded-v2")
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("unknown store_layout"),
            "{err:#}"
        );

        let (store, artifacts) = (dir.join("store"), dir.join("artifacts"));
        let state = load(&store, &artifacts, "sharded-v1")
            .unwrap()
            .into_state()
            .unwrap();
        assert!(state.store.is_sharded());
        drop(state);
        drop(
            load(&store, &artifacts, "sharded-v1")
                .unwrap()
                .into_state()
                .unwrap(),
        );

        for unsharded in ["old-store", "old-artifacts"] {
            let old = dir.join(unsharded);
            std::fs::create_dir_all(old.join("blobs/sha256")).unwrap();
            let cfg = match unsharded {
                "old-store" => load(&old, &dir.join("new-artifacts"), "sharded-v1"),
                _ => load(&dir.join("new-store"), &old, "sharded-v1"),
            };
            let err = cfg.unwrap().into_state().map(|_| ()).unwrap_err();
            assert!(
                format!("{err:#}").contains(&format!("{} is an unsharded store", old.display())),
                "{err:#}"
            );
            assert!(
                !old.join(crate::layout::LAYOUT_LOCK).exists(),
                "opened {unsharded}"
            );
        }
        assert!(!dir.join("new-store").exists() && !dir.join("new-artifacts").exists());

        // A store made unsharded past the check is refused as opened: a new image store, then
        // a new artifact store beside a sharded image store.
        let _unsharded = crate::layout::NewUnsharded::set();
        for (store, artifacts, refused) in [
            ("late-store", "late-artifacts", "late-store"),
            ("store", "late-artifacts-2", "late-artifacts-2"),
        ] {
            let (store, artifacts) = (dir.join(store), dir.join(artifacts));
            let err = load(&store, &artifacts, "sharded-v1")
                .unwrap()
                .into_state()
                .map(|_| ())
                .unwrap_err();
            let refused = dir.join(refused);
            assert!(
                format!("{err:#}")
                    .contains(&format!("{} is an unsharded store", refused.display())),
                "{err:#}"
            );
        }
    }

    /// `[artifacts]` takes a root and a cap, nothing else; `serve` opens and binds it, and
    /// `vk-registry gc` collects it with the store the config names.
    #[test]
    fn the_artifact_store_loads_and_is_bound() {
        let dir = crate::testtmp::root().join("config-artifacts");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.toml");
        let (store, artifacts) = (dir.join("store"), dir.join("artifacts"));
        let load = |body: &str| {
            std::fs::write(&p, format!("root = {store:?}\n{body}")).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let cfg = load(&format!(
            "[artifacts]\nroot = {artifacts:?}\ncap = \"2T\"\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.artifacts,
            Some(crate::artifacts::ArtifactsSpec {
                root: artifacts.clone(),
                cap: 2 << 40,
                publish: Vec::new(),
                ..Default::default()
            })
        );
        assert_eq!(
            ServerConfig::status_store_of(Some(&p), None).unwrap().2,
            ServerConfig::gc_store_of(Some(&p), None).unwrap().artifacts
        );
        assert_eq!(
            ServerConfig::gc_store_of(Some(&p), None).unwrap().artifacts,
            Some(artifacts.clone())
        );
        assert_eq!(
            ServerConfig::gc_store_of(Some(&p), Some(dir.join("other")))
                .unwrap()
                .artifacts,
            None,
            "an explicit root is another store"
        );
        let state = cfg.into_state().unwrap();
        let bound = state.store.artifacts().expect("bound");
        assert_eq!((bound.root(), bound.cap()), (artifacts.as_path(), 2 << 40));
        assert!(load("").unwrap().artifacts.is_none());
        for bad in [
            "[artifacts]\nroot = \"/a\"\n".to_string(),
            "[artifacts]\ncap = 1\n".to_string(),
            "[artifacts]\nroot = \"/a\"\ncap = \"lots\"\n".to_string(),
            "[artifacts]\nroot = \"/a\"\ncap = 1\nprefix = \"x\"\n".to_string(),
        ] {
            assert!(load(&bad).is_err(), "{bad}");
        }
        let inside = load(&format!(
            "[artifacts]\nroot = {:?}\ncap = 1\n",
            store.join("artifacts")
        ))
        .unwrap();
        assert!(inside.into_state().is_err());
        // A maintenance key file is read when the store opens.
        let keys = dir.join("keys");
        let with_keys =
            format!("[artifacts]\nroot = {artifacts:?}\ncap = 1\nmaintenance_keys = {keys:?}\n");
        let cfg = load(&with_keys).unwrap();
        assert_eq!(
            cfg.artifacts.as_ref().unwrap().maintenance_keys.as_deref(),
            Some(keys.as_path())
        );
        assert!(cfg.into_state().is_err(), "no such file");
        let (key, line) = crate::artifacts::maintenance::new_key("ops").unwrap();
        std::fs::write(&keys, format!("{line}\n")).unwrap();
        let state = load(&with_keys).unwrap().into_state().unwrap();
        let bound = state.store.artifacts().unwrap();
        assert_eq!(bound.maintenance_key(&key), Some("ops"));
        // `vk-registry gc` refuses one store named twice before sweeping either.
        for overlapping in [store.clone(), store.join("artifacts"), dir.clone()] {
            std::fs::write(
                &p,
                format!("root = {store:?}\n[artifacts]\nroot = {overlapping:?}\ncap = 1\n"),
            )
            .unwrap();
            let Err(e) = ServerConfig::gc_store_of(Some(&p), None) else {
                panic!("not refused")
            };
            assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        }
    }

    /// `[[publish.root]]` names a root and its policies, needs `[artifacts]`, and refuses a
    /// root named twice, a malformed pattern, an atomic path below a top directory and a
    /// malformed quota; quotas are sizes, entries or both.
    #[test]
    fn publication_roots_load_with_their_policies() {
        let dir = crate::testtmp::root().join("config-publish");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.toml");
        let (store, artifacts) = (dir.join("store"), dir.join("artifacts"));
        let load = |body: &str| {
            std::fs::write(
                &p,
                format!("root = {store:?}\n[artifacts]\nroot = {artifacts:?}\ncap = 1\n{body}"),
            )
            .unwrap();
            ServerConfig::load(&p, None, None)
        };
        let cfg = load(
            "quota = { pipeline = \"50G\", project = { bytes = 1024, entries = 10 } }\n\
             [[publish.root]]\nname = \"release\"\nmutable = [\"iso/*/latest*\"]\n\
             ordered = [\"**/latest*\"]\ncreate_once = [\"delivery/*\"]\natomic = [\"repo\"]\n\
             quota = { qa = \"1T\", \"qa/scratch\" = { entries = 5 }, \"*\" = 300 }\n\
             [[publish.root]]\nname = \"docs\"\n",
        )
        .unwrap();
        let spec = cfg.artifacts.unwrap();
        use crate::artifacts::quota::Quota;
        assert_eq!(
            spec.quota,
            crate::artifacts::quota::PipelineQuotas {
                pipeline: Quota {
                    bytes: Some(50 << 30),
                    entries: None
                },
                project: Quota {
                    bytes: Some(1024),
                    entries: Some(10)
                },
            }
        );
        let roots = spec.publish;
        assert_eq!(
            roots[0].quotas("qa"),
            (
                Quota {
                    bytes: Some(1 << 40),
                    entries: None
                },
                vec![(
                    vec!["scratch".to_string()],
                    Quota {
                        bytes: None,
                        entries: Some(5)
                    }
                )]
            )
        );
        assert_eq!(roots[0].quotas("iso").0.bytes, Some(300));
        assert!(roots[1].quotas("iso").0.is_none());
        assert_eq!(roots.len(), 2);
        let release = &roots[0];
        assert_eq!(release.name, "release");
        assert!(release.mutable(&["iso", "main", "latest.iso"]));
        assert!(release.ordered(&["iso", "main", "latest.iso"]));
        assert!(release.create_once(&["delivery", "1.0"]));
        assert!(release.atomic("repo"));
        assert!(!roots[1].mutable(&["anything"]));
        for bad in [
            "[[publish.root]]\nname = \"a\"\n[[publish.root]]\nname = \"a\"\n",
            "[[publish.root]]\nname = \"A\"\n",
            "[[publish.root]]\nname = \"a\"\nmutable = [\"x//y\"]\n",
            "[[publish.root]]\nname = \"a\"\natomic = [\"repo/pool\"]\n",
            "[[publish.root]]\nname = \"a\"\nquota = 1\n",
            "[[publish.root]]\nname = \"a\"\nquota = { \"a/*\" = 1 }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { a = \"lots\" }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { a = { files = 1 } }\n",
            "quota = { pipelines = 1 }\n",
            "quota = { pipeline = {} }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { a = {} }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { tags = 1 }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { \"a b\" = 1 }\n",
            "[[publish.root]]\nname = \"a\"\nquota = { \"a/\" = 1 }\n",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        std::fs::write(
            &p,
            format!("root = {store:?}\n[[publish.root]]\nname = \"a\"\n"),
        )
        .unwrap();
        let Err(e) = ServerConfig::load(&p, None, None) else {
            panic!("not refused")
        };
        assert!(format!("{e:#}").contains("[artifacts]"), "{e:#}");
    }

    /// `vk-registry gc` reads `[[gc.prefix]]` from a file `serve` would refuse for other
    /// keys, and applies them only to the store that file names.
    #[test]
    fn gc_store_of_takes_the_windows_of_the_config_naming_the_store() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcstore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.toml");
        let store = dir.join("store");
        let write = |gc: &str| {
            std::fs::write(
                &path,
                format!("root = {store:?}\nmax_connections = 0\n\n{gc}"),
            )
            .unwrap();
        };
        write("[[gc.prefix]]\npath = \"ci\"\nretention_days = 2\n");
        assert!(ServerConfig::load(&path, None, None).is_err());
        let gc = ServerConfig::gc_store_of(Some(&path), None).unwrap();
        assert_eq!(gc.unapplied, 0);
        assert_eq!(gc.root, store);
        assert_eq!(
            gc.windows,
            vec![crate::PrefixWindow::from(&GcPrefix {
                path: "ci".into(),
                retention_hours: 48
            })]
        );
        let other = dir.join("other");
        assert_eq!(
            ServerConfig::gc_store_of(Some(&path), Some(other.clone())).unwrap(),
            GcStore {
                unapplied: 1,
                ..GcStore::bare(other.clone())
            },
            "an explicit root is another store"
        );
        assert_eq!(
            ServerConfig::gc_store_of(None, Some(other.clone())).unwrap(),
            GcStore::bare(other)
        );
        write("[[gc.prefix]]\npath = \"ci\"\nretention_days = 0\n");
        assert!(ServerConfig::gc_store_of(Some(&path), None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A registry leaving `[hub] tokens` off keeps the config hash it had before the setting
    /// existed; turning it on changes the hash.
    #[test]
    fn hub_tokens_change_the_config_hash_only_when_on() {
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        cfg.hub.tokens = true;
        assert_ne!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
    }

    /// Without `[artifacts]` the hash stays unchanged. Only the cap affects it.
    #[test]
    fn the_artifact_store_is_in_the_config_hash() {
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        let without = cfg.hub_facts().config_hash;
        assert_eq!(without, "e3609a2059e9c15e");
        let spec = |root: &str, cap| crate::artifacts::ArtifactsSpec {
            root: root.into(),
            cap,
            publish: Vec::new(),
            ..Default::default()
        };
        cfg.artifacts = Some(spec("/a", 1 << 40));
        let with = cfg.hub_facts().config_hash;
        assert_ne!(with, without);
        cfg.artifacts = Some(spec("/elsewhere", 1 << 40));
        assert_eq!(cfg.hub_facts().config_hash, with);
        cfg.artifacts = Some(spec("/a", 1 << 41));
        assert_ne!(cfg.hub_facts().config_hash, with);
    }

    /// With `[artifacts.fold]`, files are folded as they age, after 48 h by default. The registry
    /// and a command that works on its store read the same value. A value that is not a duration
    /// above 0 is an error, and so is an unknown key. The config hash covers the section only when
    /// it is there.
    #[test]
    fn files_are_folded_as_they_age_only_with_their_section() {
        let dir = crate::testtmp::root().join("config-fold");
        std::fs::create_dir_all(&dir).unwrap();
        let load = |fold: &str| {
            let path = dir.join("config.toml");
            let text = format!(
                "root = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n{fold}",
                dir.join("image"),
                dir.join("artifacts")
            );
            std::fs::write(&path, text).unwrap();
            let cfg = ServerConfig::load(&path, None, None)?;
            let after = cfg.artifacts.as_ref().unwrap().fold_after;
            let alone = ServerConfig::fold_store_of(&path).unwrap().1.fold_after;
            assert_eq!(after, alone);
            anyhow::Ok((after.map(|a| a.as_secs()), cfg.hub_facts().config_hash))
        };
        let after = |fold: &str| load(fold).unwrap().0;
        assert_eq!(after(""), None);
        assert_eq!(after("[artifacts.fold]\n"), Some(48 * 3600));
        for (text, seconds) in [("90s", 90), ("30m", 1800), ("12h", 43_200), ("7d", 604_800)] {
            let fold = format!("[artifacts.fold]\nafter = {text:?}\n");
            assert_eq!(after(&fold), Some(seconds));
        }
        for wrong in [
            "after = \"soon\"",
            "after = \"48\"",
            "after = \"-1h\"",
            "after = \"0s\"",
            "after = \"\"",
            "after = \"99999999999999999999d\"",
            "after = \"9999999999999999d\"",
            "after = 48",
            "every = \"1h\"",
        ] {
            let e = load(&format!("[artifacts.fold]\n{wrong}\n")).unwrap_err();
            let name = wrong.split(' ').next().unwrap();
            assert!(format!("{e:#}").contains(name), "{wrong}: {e:#}");
        }
        let hash = |fold: &str| load(fold).unwrap().1;
        assert_eq!(
            hash("[artifacts.fold]\n"),
            hash("[artifacts.fold]\nafter = \"2d\"\n")
        );
        assert_ne!(hash("[artifacts.fold]\n"), hash(""));
    }

    /// The config hash includes each root's policies regardless of root order.
    #[test]
    fn publication_policies_are_in_the_config_hash() {
        use crate::artifacts::policy::{PathGlob, PublishRoot};
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        let root = |name: &str, mutable: &[&str]| PublishRoot {
            name: name.into(),
            mutable: mutable
                .iter()
                .map(|g| PathGlob::parse(g).unwrap())
                .collect(),
            ..PublishRoot::default()
        };
        let with_quota = |publish: Vec<PublishRoot>, quota| {
            let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
            cfg.artifacts = Some(crate::artifacts::ArtifactsSpec {
                root: "/a".into(),
                cap: 1 << 40,
                publish,
                quota,
                ..Default::default()
            });
            cfg.hub_facts().config_hash
        };
        let with = |publish| with_quota(publish, Default::default());
        let none = with(Vec::new());
        let two = with(vec![root("a", &["x/*"]), root("b", &[])]);
        assert_ne!(two, none);
        assert_eq!(with(vec![root("b", &[]), root("a", &["x/*"])]), two);
        assert_ne!(with(vec![root("a", &["x/**"]), root("b", &[])]), two);
        let q = crate::artifacts::quota::Quota {
            bytes: Some(1),
            entries: None,
        };
        let mut quoted = root("a", &["x/*"]);
        quoted.quota.insert("x".into(), q);
        assert_ne!(with(vec![quoted, root("b", &[])]), two);
        let pipeline = crate::artifacts::quota::PipelineQuotas {
            pipeline: q,
            ..Default::default()
        };
        assert_ne!(with_quota(Vec::new(), pipeline), none);
        cfg.artifacts = None;
        assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
    }

    /// A `[[gc.prefix]]` window of whole days keeps the config hash it had before windows took
    /// hours, however it is written; a partial day changes it.
    #[test]
    fn a_window_in_days_keeps_the_config_hash() {
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        cfg.gc_prefixes = vec![GcPrefix {
            path: "ci".into(),
            retention_hours: 48,
        }];
        assert_eq!(cfg.hub_facts().config_hash, "5518337ce462a4f4");
        cfg.gc_prefixes[0].retention_hours = 47;
        assert_ne!(cfg.hub_facts().config_hash, "5518337ce462a4f4");
    }

    /// A registry leaving `[hub] min_retention_days` unset keeps the config hash it had when it
    /// defaulted to 7; setting it, even to 7, changes the hash.
    #[test]
    fn an_unset_retention_floor_keeps_the_config_hash() {
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        assert_eq!(cfg.hub.min_retention_days, None);
        assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        cfg.hub.min_retention_days = Some(7);
        assert_ne!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
    }

    /// Of the two view settings, only `s3 = false` changes the default config hash.
    /// Either legacy `webdav` value loads with S3 enabled by default.
    #[test]
    fn the_s3_view_is_on_unless_turned_off() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-s3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None).unwrap()
        };
        assert!(load("").s3);
        assert!(load("s3 = true\n").s3);
        assert!(!load("s3 = false\n").s3);
        for webdav in ["webdav = false\n", "webdav = true\n"] {
            let cfg = load(webdav);
            assert!(cfg.s3, "{webdav}");
            assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e", "{webdav}");
        }
        assert!(
            webdav_ignored(Path::new("/etc/r.toml")).contains("/etc/r.toml: `webdav` is ignored")
        );
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        assert!(cfg.hub_facts().s3, "the hub is told");
        cfg.s3 = false;
        assert_ne!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        assert!(!cfg.hub_facts().s3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[hub] update_drain_minutes` defaults to an hour, takes 1 to 1440, and changes the config
    /// hash only when set to something else.
    #[test]
    fn the_update_drain_defaults_to_an_hour_and_is_bounded() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-drain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let default = load("[hub]\nallow = [\"update\"]\n").unwrap();
        assert_eq!(
            default.hub.update_drain(),
            std::time::Duration::from_secs(3600)
        );
        assert_eq!(
            load("[hub]\nupdate_drain_minutes = 1440\n")
                .unwrap()
                .hub
                .update_drain_minutes,
            1440
        );
        for bad in [0, 1441] {
            let Err(e) = load(&format!("[hub]\nupdate_drain_minutes = {bad}\n")) else {
                panic!("{bad} minutes is taken");
            };
            assert!(format!("{e:#}").contains("1 to 1440"), "{e:#}");
        }
        let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), "/s".into());
        assert_eq!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        cfg.hub.update_drain_minutes = 5;
        assert_ne!(cfg.hub_facts().config_hash, "e3609a2059e9c15e");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With `[hub] tokens = true`, a shared secret that reads as a hub token is refused.
    #[test]
    fn a_shared_secret_that_reads_as_a_hub_token_is_refused_with_tokens_on() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-vkt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("secret");
        std::fs::write(&secret, "vkt_shared\n").unwrap();
        let mut bearer = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), dir.join("s"));
        bearer.token_file = Some(secret.clone());
        let mut basic = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), dir.join("s"));
        basic.username = Some("ci".into());
        basic.password_file = Some(secret);
        for mut cfg in [bearer, basic] {
            assert!(cfg.build_auth().is_ok(), "tokens off: any secret");
            cfg.hub.tokens = true;
            let err = cfg.build_auth().err().unwrap().to_string();
            assert!(err.contains("hub token"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[hub] release_keys` check a release signed as `vk-registry`'s, not as `vk`'s.
    #[test]
    fn hub_release_keys_take_a_registry_release_only() {
        use vk_peer::release_key::{Program, generate, sign};
        let dir = std::env::temp_dir().join(format!("vk-regserve-signed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("release.pk8");
        let settings = HubSettings {
            release_keys: vec![generate(&key).unwrap()],
            ..HubSettings::default()
        };
        let binary = dir.join("vk-registry");
        std::fs::write(&binary, b"a vk-registry").unwrap();
        let sha = vk_peer::update::hash_file(&binary).unwrap();
        let policy = settings.release_policy().unwrap();
        let signed = sign(&key, &binary, "0.89.0", Program::Registry).unwrap();
        policy.check(&sha, "0.89.0", Some(&signed)).unwrap();
        let as_vk = sign(&key, &binary, "0.89.0", Program::Vk).unwrap();
        assert!(policy.check(&sha, "0.89.0", Some(&as_vk)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[dist]` is checked whole at load: each rule refuses the file with its own error, and
    /// what it accepts becomes the spec the listener serves.
    #[test]
    fn a_dist_table_is_checked_at_load() {
        let dir = crate::testtmp::root().join("config-dist");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
        };
        let base = "addr = \"127.0.0.1:5000\"\nroot = \"/srv/r\"\n\
                    [artifacts]\nroot = \"/srv/a\"\ncap = \"1G\"\n\
                    [[publish.root]]\nname = \"product\"\naccess = \"anonymous\"\nhttp = true\n\
                    [[publish.root]]\nname = \"private\"\n";
        let tls = "tls_cert = \"/etc/c.pem\"\ntls_key = \"/etc/k.pem\"\n";
        let with = |dist: &str| format!("{base}[dist]\n{dist}");
        let cfg = load(&with(&format!(
            "addr = \"0.0.0.0:8443\"\nhttp_addr = \"0.0.0.0:8080\"\n{tls}\
             url = \"https://repositories.example/\"\n\
             hosts = [{{ name = \"repositories.example\", roots = [\"product\"] }}, \
             {{ name = \"*\", roots = [\"*\"] }}]\nkeys = \"/etc/keys\"\n"
        )))
        .unwrap();
        let d = cfg.artifacts.as_ref().unwrap().dist.as_ref().unwrap();
        assert_eq!(d.addr, Some("0.0.0.0:8443".parse().unwrap()));
        assert_eq!(d.url.as_deref(), Some("https://repositories.example"));
        assert_eq!(d.hosts.len(), 2);
        assert_eq!((d.max_connections, d.max_connections_per_client), (256, 64));
        let roots = &cfg.artifacts.as_ref().unwrap().publish;
        assert_eq!(roots[0].access, crate::artifacts::policy::Access::Anonymous);
        assert!(roots[0].http);
        assert_eq!(roots[1].access, crate::artifacts::policy::Access::Key);
        // the top-level pair serves HTTPS when [dist] names none
        let top = format!("{tls}{base}[dist]\naddr = \"0.0.0.0:8443\"\n");
        let cfg = load(&top).unwrap();
        let d = cfg.artifacts.unwrap().dist.unwrap();
        assert_eq!(d.tls.unwrap().0, PathBuf::from("/etc/c.pem"));

        let refused = |body: String, says: &str| {
            let err = format!("{:#}", load(&body).map(|_| ()).unwrap_err());
            assert!(err.contains(says), "{says:?} not in {err:?} for {body}");
        };
        refused(
            "[dist]\nhttp_addr = \"0.0.0.0:8080\"\n".into(),
            "needs the [artifacts] store it serves",
        );
        refused(with("max_connections = 1\n"), "serves nowhere");
        // /public alone needs no separate socket or TLS pair.
        let d = load(&with("public = true\n"))
            .unwrap()
            .artifacts
            .unwrap()
            .dist
            .unwrap();
        assert!(d.public);
        assert_eq!((d.addr, d.http_addr), (None, None));
        refused(with("addr = \"0.0.0.0:8443\"\n"), "addr serves HTTPS");
        refused(
            with("addr = \"0.0.0.0:8443\"\ntls_cert = \"/etc/c.pem\"\n"),
            "set together",
        );
        refused(
            with(&format!("addr = \"127.0.0.1:5000\"\n{tls}")),
            "listen on the same address",
        );
        refused(
            with("http_addr = \"127.0.0.1:5000\"\n"),
            "listen on the same address",
        );
        refused(
            with(&format!(
                "addr = \"0.0.0.0:80\"\nhttp_addr = \"0.0.0.0:80\"\n{tls}"
            )),
            "listen on the same address",
        );
        for (hosts, says) in [
            ("[]", "hosts is empty"),
            (
                "[{ name = \"a.example\", roots = [\"*\"] }, { name = \"a.example\", roots = [\"*\"] }]",
                "listed twice",
            ),
            (
                "[{ name = \"A.example\", roots = [\"*\"] }]",
                "not *, a lowercase DNS name",
            ),
            (
                "[{ name = \"a.example.\", roots = [\"*\"] }]",
                "not *, a lowercase DNS name",
            ),
            (
                "[{ name = \"[::1]\", roots = [\"*\"] }]",
                "not *, a lowercase DNS name",
            ),
            (
                "[{ name = \"0:0::1\", roots = [\"*\"] }]",
                "not *, a lowercase DNS name",
            ),
            ("[{ name = \"a.example\", roots = [] }]", "sees no root"),
            (
                "[{ name = \"a.example\", roots = [\"*\", \"product\"] }]",
                "mixes *",
            ),
            (
                "[{ name = \"a.example\", roots = [\"other\"] }]",
                "root \"other\" is not a [[publish.root]]",
            ),
        ] {
            refused(
                with(&format!("http_addr = \"0.0.0.0:8080\"\nhosts = {hosts}\n")),
                says,
            );
        }
        for ok in ["::1", "10.0.0.1", "a-b.example", "*"] {
            load(&with(&format!(
                "http_addr = \"0.0.0.0:8080\"\nhosts = [{{ name = \"{ok}\", roots = [\"*\"] }}]\n"
            )))
            .unwrap();
        }
        for url in [
            "http://repositories.example",
            "https://repositories.example/path",
            "https://repositories.example?x",
            "https://",
            "https://user@repositories.example",
            "https://repositories.example:99999",
            "https://repositories.example:0",
        ] {
            refused(
                with(&format!("addr = \"0.0.0.0:8443\"\n{tls}url = \"{url}\"\n")),
                "[dist] url",
            );
        }
        refused(
            with("http_addr = \"0.0.0.0:8080\"\nurl = \"https://repositories.example\"\n"),
            "url names the HTTPS listener: set addr",
        );
        refused(
            base.replace("access = \"anonymous\"", "access = \"public\"") + "",
            "neither \"key\" nor \"anonymous\"",
        );
        refused(
            base.replace("access = \"anonymous\"\n", ""),
            "plain HTTP serves anonymous roots only",
        );
        for reserved in ["c", "icons"] {
            let named = base.replace("name = \"private\"", &format!("name = \"{reserved}\""));
            // a property of the listener, not of the store: legal without [dist]
            load(&named).unwrap();
            refused(
                format!("{named}[dist]\nhttp_addr = \"0.0.0.0:8080\"\n"),
                &format!("cannot serve a root named \"{reserved}\""),
            );
        }
        refused(
            with("http_addr = \"0.0.0.0:8080\"\nmax_connections = 0\n"),
            "at least 1",
        );
        refused(
            with(
                "http_addr = \"0.0.0.0:8080\"\nmax_connections = 2\nmax_connections_per_client = 3\n",
            ),
            "is above",
        );
        refused(with("http_addr = \"0.0.0.0:8080\"\nnope = 1\n"), "nope");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[dist]`, `access` and `http` change the hash only when set, and the order of hosts
    /// and of their roots does not.
    #[test]
    fn dist_changes_the_config_hash_only_when_set() {
        let dir = crate::testtmp::root().join("config-dist-hash");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hash = |body: &str| {
            let p = dir.join("c.toml");
            std::fs::write(&p, body).unwrap();
            ServerConfig::load(&p, None, None)
                .unwrap()
                .hub_facts()
                .config_hash
        };
        let base = "[artifacts]\nroot = \"/srv/a\"\ncap = \"1G\"\n\
                    [[publish.root]]\nname = \"a\"\n[[publish.root]]\nname = \"b\"\n";
        let without = hash(base);
        assert_eq!(
            hash(&base.replace(
                "name = \"a\"\n",
                "name = \"a\"\naccess = \"key\"\nhttp = false\n"
            )),
            without
        );
        let anonymous =
            hash(&base.replace("name = \"a\"\n", "name = \"a\"\naccess = \"anonymous\"\n"));
        assert_ne!(anonymous, without);
        let with = |hosts: &str| {
            hash(&format!(
                "{base}[dist]\nhttp_addr = \"0.0.0.0:8080\"\nhosts = {hosts}\n"
            ))
        };
        let one = with(
            "[{ name = \"x.example\", roots = [\"a\", \"b\"] }, { name = \"*\", roots = [\"a\"] }]",
        );
        assert_ne!(one, without);
        assert_eq!(
            with(
                "[{ name = \"*\", roots = [\"a\"] }, { name = \"x.example\", roots = [\"b\", \"a\"] }]"
            ),
            one
        );
        assert_ne!(with("[{ name = \"*\", roots = [\"a\"] }]"), one);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
