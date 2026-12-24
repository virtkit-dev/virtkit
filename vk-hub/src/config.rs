//! `hub.toml`: where the hub listens, its TLS certificate, and where it keeps its data.
//!
//! ```toml
//! addr = "0.0.0.0:8443"
//! tls_cert = "/etc/vk-hub/cert.pem"
//! tls_key = "/etc/vk-hub/key.pem"
//! data_dir = "/var/lib/vk-hub"
//! # The web UI: off unless `ui_addr` is set.
//! ui_addr = "0.0.0.0:8444"
//! ui_url = "https://hub.example.com:8444"  # what browsers reach it as
//! ui_tls_cert = "/etc/vk-hub/ui-cert.pem"  # default: tls_cert/tls_key
//! ui_tls_key = "/etc/vk-hub/ui-key.pem"
//! # Where `vk-hub release fetch` downloads releases from; "none" turns fetching off.
//! release_repository = "https://github.com/virtkit-dev/virtkit"
//! # How long a node holding a placed job may be unreachable before the job is lost.
//! job_lost_after_secs = 300
//! # How many placed jobs' records the job history keeps, newest first, until an operator
//! # sets it on the web UI's Jobs page.
//! job_history = 100000
//! # How much of the end of a failed job's output is kept, with its record, once its producer
//! # settles it; "0" keeps none.
//! kept_failure_output = "256K"
//! # Bytes retained from the end of any other finished job's output once settled ("0" keeps
//! # none), capped by kept_output_total. The cache evicts the oldest retained tails first
//! # to stay within kept_output_total, which counts them as stored, compressed.
//! kept_output = "1M"
//! kept_output_total = "1G"
//! # A job whose image its node builds goes first to a node that still holds that image while
//! # that node's load per CPU, the job's vCPUs added, stays below this ("0" turns the preference
//! # off) and, without the job, is at most image_affinity_max_extra_load above the least loaded
//! # node's.
//! image_affinity_max_load = 0.7
//! image_affinity_max_extra_load = 0.25
//! # The longest a placed job's registry token lives, whatever its timeout: 60 to 604800, the
//! # most a registry token may live.
//! max_job_token_secs = 86400
//!
//! # What placed jobs are held to.
//! [jobs]
//! # Resolve the hub's egress rules (`vk-hub egress`) for each placed job and place it only on a
//! # node that enforces them, and give gitlab-runner's jobs the Fallback rule; off, the rules
//! # restrict nothing.
//! egress_rules = true
//! # Place jobs only on nodes that cache their builds by the job's project, protection and
//! # scope (`ci-build`) and never lend a job's guest their registry credential; off, a node
//! # of an older release still takes jobs and caches their builds in its shared cache.
//! require_job_build_cache = true
//!
//! # What enrolling nodes are given.
//! [nodes]
//! # The keys a `vk` release must be signed by (`vk release-key sign`): each node pins them
//! # when it enrolls and, with any, refuses an unsigned release unless its own config says
//! # otherwise. A node's `[node] release_keys` replaces them. Changing them reaches only nodes
//! # that enroll afterwards.
//! release_keys = ["<base64 ed25519 public key>"]
//!
//! # Whether operators may update the hub to a vk-hub release it holds, from the web UI or
//! # with `vk-hub update`; off unless set. The hub executes the release in its place, handing
//! # it its listening sockets, and goes back to the binary it ran should the release not
//! # come up — which needs a supervisor that restarts `vk-hub serve`.
//! [update]
//! allow = true
//! # The keys a release must be signed by (`vk release-key sign --program vk-hub`): with any,
//! # an unsigned release is refused unless require_signed = false.
//! release_keys = ["<base64 ed25519 public key>"]
//! # An older release is refused unless this is set.
//! allow_downgrade = false
//!
//! # Sign-in to the web UI through an OIDC provider; off unless set.
//! [oidc]
//! issuer = "https://login.example.com/app/1"
//! client_id = "vk-hub"
//! client_secret_file = "/etc/vk-hub/oidc-secret"
//!
//! # Placed jobs get no publication grants by default (`crate::dirs`). Grant directories
//! # in job tokens by enrollment ID (`vk-hub gitlabs list`) and project path glob or ID.
//! # Filter by ref_type, protected, or name globs in refs and jobs. GitLab controls
//! # who can push to a branch. Use source to filter pipelines (push, schedule, ...).
//! # Use ordered [[subject.route]] tables in place of grant and share. The first matching
//! # route supplies the grants. The share rules of all routes apply.
//! [[subject]]
//! gitlab = "<enrollment ID>"
//! project = "group/project"
//! ref_type = "branch"
//! products = ["alpha", "beta"]
//! grant = [
//!   { dir = "{product}:ci/others/{ref_}/" },
//!   { dir = "alpha:reports/{ref_}/", trust = ["protected"] },
//! ]
//!
//! # Registry ID (`vk-hub registries list`) for all pipeline spaces and publication
//! # directories, independent of the nodes' image registries. If unset, the hub uses
//! # its recorded choice only while it is the sole candidate. With no recorded choice,
//! # the hub selects the sole candidate.
//! [artifacts]
//! registry = "<registry ID>"
//! ```
//!
//! Every key is optional. Sessions bind to the TLS 1.3 exporter. Plain HTTP is allowed only
//! on loopback: enrollment tokens travel in the request body and plaintext sessions have
//! no channel binding, so sessions on an open network need TLS. Only TLS 1.3 is supported.
//! The web UI's listener is held to the same rule — its session cookie is a bearer
//! credential — and serves its own certificate or the node listener's; `ui_url` may be
//! `http://` only for a loopback host. Even on loopback, plain http shares the session cookie
//! with every other http service on that host, whatever its port — browsers keep cookies
//! apart by host, not port — so a UI opened on a machine that serves anything else on
//! loopback wants TLS too.
//!
//! `[oidc]` needs the web UI, reached over https: the provider sends browsers back to
//! `<ui_url>/auth/callback`, which is the redirect URI to register with it. Who may sign in,
//! and as what, is granted with `vk-hub accounts`, not here.

use std::fs::File;
use std::io::BufReader;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio_rustls::TlsAcceptor;

use crate::store::MAX_JOB_HISTORY;

/// `[[subject]]` tables, each checked ([`crate::dirs::DirSubject::check`]).
fn checked_subjects(
    subjects: Vec<crate::dirs::DirSubject>,
) -> Result<Vec<crate::dirs::DirSubject>> {
    if subjects.len() > crate::dirs::MAX_SUBJECTS {
        bail!("at most {} [[subject]] tables", crate::dirs::MAX_SUBJECTS);
    }
    for (i, s) in subjects.iter().enumerate() {
        if let Err(why) = s.check() {
            bail!("[[subject]] {}: {why}", i + 1);
        }
    }
    Ok(subjects)
}

/// Where the hub listens when the config names no address: loopback only, since with no TLS
/// that is the one place it may serve.
pub const DEFAULT_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);

/// The most of a failed job's output `kept_failure_output` may keep: the database holds it for
/// every failed job in the history, and the admin socket's reply carries it whole.
const MAX_KEPT_FAILURE_OUTPUT: u64 = 4 << 20;

/// The most of any other job's output `kept_output` may keep: the admin socket's reply
/// carries it whole.
const MAX_KEPT_OUTPUT: u64 = 4 << 20;

/// The most `kept_output_total` may hold, compressed: the database holds it all.
const MAX_KEPT_OUTPUT_TOTAL: u64 = 64 << 30;

/// The most keys `[nodes] release_keys` may list: enough for a rotation's overlap, few enough
/// that every enrollment answer stays small.
const MAX_NODE_RELEASE_KEYS: usize = 16;

/// The resolved configuration.
#[derive(Debug)]
pub struct HubConfig {
    pub addr: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub ui: Option<UiConfig>,
    /// Where releases are fetched from; `None` with fetching off.
    pub release_source: Option<crate::fetch::Source>,
    /// How long a node holding a placed job may be unreachable before the job is lost.
    pub job_lost_after: std::time::Duration,
    /// How many placed jobs' records the job history keeps; `None` when unset.
    pub job_history: Option<usize>,
    /// How many bytes from the end of a failed job's output are kept once it is settled.
    pub kept_failure_output: u64,
    /// Bytes retained from the end of any other finished job's output once settled, capped
    /// by `kept_output_total`. The cache's total also stays within that limit.
    pub kept_output: u64,
    /// Total byte limit for those tails as stored, compressed; the oldest retained tails are
    /// evicted first.
    pub kept_output_total: u64,
    /// When a node holding a job's image is preferred.
    pub image_affinity: crate::jobs::Affinity,
    /// The longest a registry token the hub mints lives.
    pub max_job_token: std::time::Duration,
    /// `[jobs] egress_rules`: whether the hub's egress rules restrict jobs.
    pub egress_rules: bool,
    /// `[jobs] require_job_build_cache`: whether placed jobs go only to nodes announcing
    /// `job_build_cache`.
    pub require_job_build_cache: bool,
    /// `[update]`: whether, and to which releases, the hub may update itself.
    pub update: UpdateConfig,
    /// `[nodes] release_keys`: the keys, base64, nodes pin at enrollment to check `vk`
    /// releases against.
    pub node_release_keys: Vec<String>,
    /// `[[subject]]`: the directory grants of placed jobs, checked.
    pub dir_subjects: Vec<crate::dirs::DirSubject>,
    /// `[artifacts] registry`: the ID of the hub's artifact registry, when it names one.
    pub artifact_registry: Option<String>,
}

/// `[update]`, checked.
#[derive(Debug, Default)]
pub struct UpdateConfig {
    /// Whether operators may update the hub.
    pub allow: bool,
    /// The signatures a release must carry.
    pub policy: vk_peer::release_key::Policy,
    /// Whether a release older than the hub's version may be installed.
    pub allow_downgrade: bool,
}

/// The web UI's listener.
#[derive(Debug)]
pub struct UiConfig {
    pub addr: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// The UI's origin as browsers reach it, `scheme://host[:port]` with no trailing slash:
    /// what sign-in links start with and what a state-changing request's `Origin` must be.
    pub url: String,
    /// Sign-in through an OIDC provider, besides the links.
    pub oidc: Option<OidcConfig>,
}

/// `[oidc]`, checked. The secret is read when the hub starts serving, not here: every
/// `vk-hub` command loads this file, and only `serve` needs the secret.
#[derive(Debug)]
pub struct OidcConfig {
    /// Without a trailing slash.
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// The OIDC role when neither an address nor `*` grant matches: viewer or `None`
    /// (the default, which admits nobody).
    pub default_role: Option<crate::store::Role>,
}

/// The file as written. `deny_unknown_fields` so a misspelt `tls_cert` fails at startup
/// rather than serving plain HTTP the operator believed was TLS.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    addr: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    ui_addr: Option<String>,
    ui_url: Option<String>,
    ui_tls_cert: Option<PathBuf>,
    ui_tls_key: Option<PathBuf>,
    release_repository: Option<String>,
    job_lost_after_secs: Option<u64>,
    job_history: Option<u64>,
    kept_failure_output: Option<String>,
    kept_output: Option<String>,
    kept_output_total: Option<String>,
    image_affinity_max_load: Option<f64>,
    image_affinity_max_extra_load: Option<f64>,
    max_job_token_secs: Option<u64>,
    jobs: Option<FileJobs>,
    nodes: Option<FileNodes>,
    update: Option<FileUpdate>,
    oidc: Option<FileOidc>,
    #[serde(default)]
    subject: Vec<crate::dirs::DirSubject>,
    artifacts: Option<FileArtifacts>,
}

/// `[artifacts]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileArtifacts {
    registry: Option<String>,
}

/// `[update]` as written; `deny_unknown_fields` for the same reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileUpdate {
    allow: Option<bool>,
    release_keys: Option<Vec<String>>,
    require_signed: Option<bool>,
    allow_downgrade: Option<bool>,
}

/// `[nodes]` as written; `deny_unknown_fields` for the same reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNodes {
    release_keys: Option<Vec<String>>,
}

/// `[jobs]` as written; `deny_unknown_fields` for the same reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileJobs {
    egress_rules: Option<bool>,
    require_job_build_cache: Option<bool>,
}

/// `[oidc]` as written; `deny_unknown_fields` for the same reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileOidc {
    issuer: String,
    client_id: String,
    client_secret_file: PathBuf,
    default_role: Option<String>,
}

impl HubConfig {
    /// The hub URL for `vk node join`, using `addr`'s port and the UI's hostname when `addr`
    /// binds every address or the UI's IP. Otherwise use `addr`'s IP; TLS accepts it only if
    /// the certificate names that IP. Returns `None` when neither supplies a host a node can dial.
    pub fn node_url(&self) -> Option<String> {
        let tls = self.tls_cert.is_some();
        // The UI's origin is normalized: `scheme://host[:port]`, an IPv6 host bracketed.
        let ui_host = || -> Option<String> {
            let authority = self.ui.as_ref()?.url.split_once("://")?.1;
            Some(match authority.strip_prefix('[') {
                Some(v6) => format!("[{}]", v6.split_once(']')?.0),
                None => authority.split(':').next()?.to_string(),
            })
        };
        let ip = self.addr.ip();
        let host = match ip {
            ip if ip.is_unspecified() => ui_host()?,
            ip if self.ui.as_ref().is_some_and(|ui| ui.addr.ip() == ip) => ui_host()?,
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            v4 => v4.to_string(),
        };
        let (scheme, default) = if tls { ("https", 443) } else { ("http", 80) };
        let port = self.addr.port();
        Some(if port == default {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        })
    }

    /// Read `path`, or the defaults when there is none.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let file = match path {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
            }
            None => FileConfig::default(),
        };
        Self::from_file(file)
    }

    fn from_file(f: FileConfig) -> Result<Self> {
        let addr = match f.addr {
            Some(a) => a.parse().with_context(|| format!("parsing addr {a:?}"))?,
            None => DEFAULT_ADDR,
        };
        let data_dir = match f.data_dir {
            Some(dir) => dir,
            None => default_data_dir()?,
        };
        if f.tls_cert.is_none() && f.tls_key.is_none() && !addr.ip().is_loopback() {
            bail!(
                "addr {addr} is not loopback and no TLS is configured: enrollment tokens and \
                 node sessions would cross the network in cleartext; set tls_cert/tls_key or \
                 bind a loopback address"
            );
        }
        let ui = match f.ui_addr {
            Some(a) => {
                let addr: SocketAddr = a
                    .parse()
                    .with_context(|| format!("parsing ui_addr {a:?}"))?;
                let (tls_cert, tls_key) = if f.ui_tls_cert.is_some() || f.ui_tls_key.is_some() {
                    (f.ui_tls_cert, f.ui_tls_key)
                } else {
                    (f.tls_cert.clone(), f.tls_key.clone())
                };
                let tls = tls_cert.is_some() || tls_key.is_some();
                if !tls && !addr.ip().is_loopback() {
                    bail!(
                        "ui_addr {addr} is not loopback and no TLS is configured: web UI \
                         sessions would cross the network in cleartext; set ui_tls_cert/\
                         ui_tls_key or tls_cert/tls_key, or bind a loopback address"
                    );
                }
                let url = match f.ui_url {
                    Some(url) => {
                        let origin = parse_origin(&url)?;
                        if tls && origin.starts_with("http://") {
                            bail!(
                                "ui_url {url:?}: the web UI's listener serves TLS, so browsers \
                                 reach it over https"
                            );
                        }
                        origin
                    }
                    None if addr.ip().is_unspecified() => bail!(
                        "ui_addr {addr} names no host a browser can reach; set ui_url to the \
                         address the UI is reached at"
                    ),
                    None => {
                        parse_origin(&format!("{}://{addr}", if tls { "https" } else { "http" }))?
                    }
                };
                let oidc = match f.oidc {
                    Some(o) => {
                        if !url.starts_with("https://") {
                            bail!("[oidc] needs the web UI reached over https: ui_url is {url:?}");
                        }
                        Some(oidc_config(o)?)
                    }
                    None => None,
                };
                Some(UiConfig {
                    addr,
                    tls_cert,
                    tls_key,
                    url,
                    oidc,
                })
            }
            None if f.ui_url.is_some() || f.ui_tls_cert.is_some() || f.ui_tls_key.is_some() => {
                bail!("ui_url, ui_tls_cert and ui_tls_key need ui_addr, which turns the web UI on")
            }
            None if f.oidc.is_some() => {
                bail!("[oidc] signs people in to the web UI, which ui_addr turns on")
            }
            None => None,
        };
        let release_source = match f.release_repository.as_deref() {
            None => Some(crate::fetch::Source::virtkit()),
            Some("none") => None,
            Some(url) => Some(crate::fetch::Source::parse(url)?),
        };
        let job_lost_after = match f.job_lost_after_secs {
            None => crate::jobs::DEFAULT_LOST_AFTER,
            Some(secs @ 1..=86_400) => std::time::Duration::from_secs(secs),
            Some(secs) => bail!("job_lost_after_secs {secs}: expected 1 to 86400"),
        };
        let job_history = match f.job_history {
            None => None,
            Some(n @ 1..=MAX_JOB_HISTORY) => Some(usize::try_from(n)?),
            Some(n) => bail!("job_history {n}: expected 1 to {MAX_JOB_HISTORY}"),
        };
        let kept_failure_output = match f.kept_failure_output.as_deref() {
            None => crate::jobs::DEFAULT_KEPT_FAILURE_OUTPUT,
            Some(size) => match parse_size(size) {
                Some(n) if n <= MAX_KEPT_FAILURE_OUTPUT => n,
                _ => bail!("kept_failure_output {size:?}: expected a size from 0 to 4M"),
            },
        };
        let kept_output = match f.kept_output.as_deref() {
            None => crate::jobs::DEFAULT_KEPT_OUTPUT,
            Some(size) => match parse_size(size) {
                Some(n) if n <= MAX_KEPT_OUTPUT => n,
                _ => bail!("kept_output {size:?}: expected a size from 0 to 4M"),
            },
        };
        let kept_output_total = match f.kept_output_total.as_deref() {
            None => crate::jobs::DEFAULT_KEPT_OUTPUT_TOTAL,
            Some(size) => match parse_size(size) {
                Some(n) if n <= MAX_KEPT_OUTPUT_TOTAL => n,
                _ => bail!("kept_output_total {size:?}: expected a size from 0 to 64G"),
            },
        };
        let default = crate::jobs::Affinity::default();
        let image_affinity = crate::jobs::Affinity {
            max_load: millionths(
                "image_affinity_max_load",
                f.image_affinity_max_load,
                2.0,
                default.max_load,
            )?,
            max_extra_load: millionths(
                "image_affinity_max_extra_load",
                f.image_affinity_max_extra_load,
                1.0,
                default.max_extra_load,
            )?,
        };
        let max_job_token = match f.max_job_token_secs {
            None => crate::tokens::DEFAULT_MAX_JOB_TOKEN,
            Some(n @ 60..=vk_hub_proto::token::MAX_TTL_SECS) => std::time::Duration::from_secs(n),
            Some(n) => bail!(
                "max_job_token_secs = {n}: expected 60 to {}",
                vk_hub_proto::token::MAX_TTL_SECS
            ),
        };
        let update = match f.update {
            Some(u) => UpdateConfig {
                allow: u.allow.unwrap_or(false),
                policy: vk_peer::release_key::Policy::from_config_in(
                    "[update]",
                    vk_peer::release_key::Program::Hub,
                    u.release_keys.as_deref().unwrap_or_default(),
                    u.require_signed,
                )?,
                allow_downgrade: u.allow_downgrade.unwrap_or(false),
            },
            None => UpdateConfig::default(),
        };
        let node_release_keys = f.nodes.and_then(|n| n.release_keys).unwrap_or_default();
        if node_release_keys.len() > MAX_NODE_RELEASE_KEYS {
            bail!("[nodes] release_keys: at most {MAX_NODE_RELEASE_KEYS} keys");
        }
        // Checked as each node will check them, so a bad key fails here rather than every join.
        vk_peer::release_key::Policy::from_config_in(
            "[nodes]",
            vk_peer::release_key::Program::Vk,
            &node_release_keys,
            None,
        )?;
        Ok(HubConfig {
            addr,
            tls_cert: f.tls_cert,
            tls_key: f.tls_key,
            data_dir,
            ui,
            release_source,
            job_lost_after,
            job_history,
            kept_failure_output,
            kept_output,
            kept_output_total,
            image_affinity,
            max_job_token,
            egress_rules: f
                .jobs
                .as_ref()
                .and_then(|j| j.egress_rules)
                .unwrap_or(false),
            require_job_build_cache: f
                .jobs
                .as_ref()
                .and_then(|j| j.require_job_build_cache)
                .unwrap_or(false),
            update,
            node_release_keys,
            dir_subjects: checked_subjects(f.subject)?,
            artifact_registry: match f.artifacts.and_then(|a| a.registry) {
                Some(id) if !vk_hub_proto::valid_id(&id) => bail!(
                    "[artifacts] registry = {id:?}: a registry's ID, as `vk-hub registries \
                     list` shows it"
                ),
                id => id,
            },
        })
    }

    /// The hub's database.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("hub.db")
    }

    /// Where each node's usage history is kept.
    pub fn history_path(&self) -> PathBuf {
        self.data_dir.join("usage.db")
    }

    /// Where release binaries are kept.
    pub fn releases_dir(&self) -> PathBuf {
        self.data_dir.join("releases")
    }

    /// Where tools definitions are kept.
    pub fn tools_dir(&self) -> PathBuf {
        self.data_dir.join("tools")
    }

    /// Where the keys registry tokens are signed with are kept.
    pub fn token_keys_dir(&self) -> PathBuf {
        self.data_dir.join("token-keys")
    }

    /// Where placed jobs' output is kept.
    pub fn jobs_dir(&self) -> PathBuf {
        self.data_dir.join("jobs")
    }

    /// Where the hub keeps its own update: its state, and the release on trial with the binary
    /// it replaces.
    pub fn update_dir(&self) -> PathBuf {
        self.data_dir.join("update")
    }

    /// The admin socket `vk-hub token` and `vk-hub nodes` reach the running hub through.
    pub fn admin_socket(&self) -> PathBuf {
        self.data_dir.join("admin.sock")
    }

    /// The TLS acceptor, or `None` for plain HTTP. The cert and key go together.
    pub fn build_tls(&self) -> Result<Option<TlsAcceptor>> {
        build_tls(
            self.tls_cert.as_deref(),
            self.tls_key.as_deref(),
            "tls_cert and tls_key",
            API_ALPN,
        )
    }
}

impl UiConfig {
    /// The web UI's TLS acceptor, or `None` for plain HTTP.
    pub fn build_tls(&self) -> Result<Option<TlsAcceptor>> {
        build_tls(
            self.tls_cert.as_deref(),
            self.tls_key.as_deref(),
            "ui_tls_cert and ui_tls_key",
            UI_ALPN,
        )
    }
}

/// `key`'s `value`, 0 to `max`, in millionths; `default` when unset.
fn millionths(key: &str, value: Option<f64>, max: f64, default: u64) -> Result<u64> {
    match value {
        None => Ok(default),
        Some(v) if (0.0..=max).contains(&v) => Ok((v * 1e6).round() as u64),
        Some(v) => bail!("{key} {v}: expected 0 to {max}"),
    }
}

/// A size in bytes, with an optional `K`, `M` or `G` suffix of powers of 1024: `256K`.
fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, shift) = [('K', 10), ('M', 20), ('G', 30)]
        .into_iter()
        .find_map(|(unit, shift)| {
            s.strip_suffix(unit)
                .or_else(|| s.strip_suffix(unit.to_ascii_lowercase()))
                .map(|n| (n, shift))
        })
        .unwrap_or((s, 0));
    // Digits alone: `parse` would take a leading `+`.
    if !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num.parse::<u64>().ok()?.checked_mul(1u64 << shift)
}

/// `[oidc]`, checked: the issuer as `vk-registry` checks its own.
fn oidc_config(o: FileOidc) -> Result<OidcConfig> {
    vk_oidc::check_base_url("[oidc] issuer", &o.issuer)?;
    if o.client_id.is_empty() {
        bail!("[oidc] client_id may not be empty");
    }
    // Anyone the provider signs in gets it, so no more than `*` may grant: a viewer.
    let default_role = match o.default_role.as_deref() {
        None | Some("none") => None,
        Some("viewer") => Some(crate::store::Role::Viewer),
        Some("operator") => bail!(
            "[oidc] default_role = \"operator\" would let anyone the provider signs in act on \
             the fleet; grant operators by address (`vk-hub accounts grant`)"
        ),
        Some(other) => bail!("[oidc] default_role {other:?}: expected viewer or none"),
    };
    Ok(OidcConfig {
        issuer: o.issuer.trim_end_matches('/').to_string(),
        client_id: o.client_id,
        client_secret_file: o.client_secret_file,
        default_role,
    })
}

/// `url` as an origin — `http` or `https`, a host and maybe a port, and no path — in the form
/// a browser's `Origin` takes: lowercase, no trailing slash, no default port. `http` is only
/// for a loopback host.
fn parse_origin(url: &str) -> Result<String> {
    let bad = || {
        anyhow::anyhow!(
            "ui_url {url:?}: expected http(s)://host[:port], with no path — the address \
             browsers reach the web UI at"
        )
    };
    let lower = url.to_ascii_lowercase();
    let trimmed = lower.strip_suffix('/').unwrap_or(&lower);
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(bad)?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err(bad()),
    };
    let (host, port) = match rest.strip_prefix('[') {
        Some(v6) => {
            let (inner, after) = v6.split_once(']').ok_or_else(bad)?;
            // Written back as a browser serializes it, so the origin compares equal. An
            // IPv4-mapped address is refused: a browser writes it in hex, std in dotted form.
            let ip: Ipv6Addr = inner
                .parse()
                .ok()
                .filter(|ip: &Ipv6Addr| ip.to_ipv4_mapped().is_none())
                .ok_or_else(bad)?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or_else(bad)?),
            };
            (format!("[{ip}]"), port)
        }
        None => {
            let (host, port) = match rest.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            };
            if host.is_empty()
                || !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-.".contains(c))
            {
                return Err(bad());
            }
            // A browser reads a host whose last label is a number as an IPv4 address, in
            // shorthand (`127.1`) or hex as well; only the dotted-quad form, which it writes
            // back as is, is taken.
            let mut labels = host.split('.').rev();
            let last = match labels.next() {
                Some("") => labels.next().unwrap_or(""),
                l => l.unwrap_or(""),
            };
            let numeric = !last.is_empty()
                && (last.bytes().all(|b| b.is_ascii_digit())
                    || last
                        .strip_prefix("0x")
                        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())));
            if numeric && host.parse::<Ipv4Addr>().is_err() {
                return Err(bad());
            }
            (host.to_string(), port)
        }
    };
    let port = match port {
        None => None,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => match p.parse::<u16>()
        {
            Ok(0) | Err(_) => return Err(bad()),
            Ok(n) if n == default_port => None,
            Ok(n) => Some(n),
        },
        Some(_) => return Err(bad()),
    };
    let loopback = host == "localhost"
        || host == "[::1]"
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
    if scheme == "http" && !loopback {
        bail!(
            "ui_url {url:?}: plain http is for a loopback host only; the session cookie would \
             cross the network in cleartext — use https"
        );
    }
    Ok(match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// What the node listener speaks: HTTP/2 under a relay's private ID alone, for its session
/// and client API requests on one connection, never `h2`, so every other client stays on
/// HTTP/1.1.
pub(crate) const API_ALPN: &[&[u8]] = &[vk_hub_proto::gitlab::ALPN, b"http/1.1"];

/// What the web UI's listener speaks.
pub(crate) const UI_ALPN: &[&[u8]] = &[b"http/1.1"];

fn build_tls(
    cert: Option<&Path>,
    key: Option<&Path>,
    what: &str,
    alpn: &[&[u8]],
) -> Result<Option<TlsAcceptor>> {
    let (cert, key) = match (cert, key) {
        (Some(c), Some(k)) => (c, k),
        (None, None) => return Ok(None),
        _ => bail!("{what} must be set together"),
    };
    acceptor(load_certs(cert)?, load_key(key)?, alpn).map(Some)
}

/// The acceptor for `certs` and `key`. TLS 1.3 only: a session signs the connection's
/// exporter, which TLS 1.2 ties to the handshake only with the extended master secret
/// (RFC 7627). `alpn` is what it offers, in its order of preference.
pub(crate) fn acceptor(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<TlsAcceptor> {
    let mut sc = rustls::ServerConfig::builder_with_provider(vk_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("building the TLS server config")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building the TLS server config")?;
    sc.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(sc)))
}

/// `$XDG_DATA_HOME/virtkit/hub`, else `~/.local/share/virtkit/hub`.
fn default_data_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("virtkit/hub"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_DATA_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".local/share/virtkit/hub"))
}

fn load_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    let mut r =
        BufReader::new(File::open(path).with_context(|| format!("opening {}", path.display()))?);
    rustls::pki_types::CertificateDer::pem_reader_iter(&mut r)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading certificates from {}", path.display()))
}

fn load_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    crate::warn_if_file_mode(
        &file,
        path,
        0o077,
        "TLS private key",
        "it is group/world-accessible — restrict it to 0600",
    );
    rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut BufReader::new(file))
        .with_context(|| format!("reading a private key from {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<HubConfig> {
        HubConfig::from_file(toml::from_str(text)?)
    }

    /// The hub's sandbox example of `docs/artifact-import.md` parses, its IDs filled in.
    #[test]
    fn the_sandbox_example_parses() {
        let doc = include_str!("../../docs/artifact-import.md");
        let example = doc
            .split("```toml\n")
            .find_map(|b| b.strip_prefix("# hub\n"))
            .and_then(|b| b.split("```").next())
            .expect("the hub's sandbox example");
        let example = example
            .replace("<registry ID>", "fedcba9876543210fedcba9876543210")
            .replace("<enrollment ID>", "0123456789abcdef0123456789abcdef");
        parse(&example).unwrap();
    }

    /// `[update]` defaults off. Configured keys require a signature by default; invalid keys
    /// and required signatures without keys are refused.
    #[test]
    fn update_is_off_unless_allowed_and_checks_its_keys() {
        let off = HubConfig::from_file(FileConfig::default()).unwrap().update;
        assert!(!off.allow && !off.policy.required() && !off.allow_downgrade);
        let key = vk_hub_proto::to_base64(&[7u8; vk_hub_proto::PUBLIC_KEY_LEN]);
        let on: FileConfig = toml::from_str(&format!(
            "[update]\nallow = true\nrelease_keys = [\"{key}\"]\nallow_downgrade = true\n"
        ))
        .unwrap();
        let on = HubConfig::from_file(on).unwrap().update;
        assert!(on.allow && on.policy.required() && on.allow_downgrade);
        for (bad, want) in [
            (
                "[update]\nrelease_keys = [\"x\"]\n",
                "is not an ed25519 public key",
            ),
            ("[update]\nrequire_signed = true\n", "needs release_keys"),
        ] {
            let file: FileConfig = toml::from_str(bad).unwrap();
            let e = HubConfig::from_file(file).unwrap_err();
            assert!(format!("{e:#}").contains(want), "{bad}: {e:#}");
        }
        assert!(toml::from_str::<FileConfig>("[update]\nalow = true\n").is_err());
    }

    /// `[nodes] release_keys` are held to what a node takes, and none by default.
    #[test]
    fn node_release_keys_are_checked_at_load() {
        assert!(parse("").unwrap().node_release_keys.is_empty());
        let key = vk_hub_proto::to_base64(&[7u8; vk_hub_proto::PUBLIC_KEY_LEN]);
        let cfg = parse(&format!("[nodes]\nrelease_keys = [\"{key}\"]\n")).unwrap();
        assert_eq!(cfg.node_release_keys, [key.as_str()]);
        let e = parse("[nodes]\nrelease_keys = [\"x\"]\n").unwrap_err();
        assert!(format!("{e:#}").contains("[nodes] release_keys"), "{e:#}");
        let many = vec![format!("\"{key}\""); MAX_NODE_RELEASE_KEYS + 1].join(", ");
        assert!(parse(&format!("[nodes]\nrelease_keys = [{many}]\n")).is_err());
        assert!(parse("[nodes]\nrelease_key = []\n").is_err());
    }

    #[test]
    fn a_default_role_admits_viewers_at_most() {
        let with = |role: &str| {
            parse(&format!(
                "ui_addr = \"127.0.0.1:8444\"\nui_url = \"https://hub.example.com:8444\"\n\
                 tls_cert = \"/c\"\ntls_key = \"/k\"\n[oidc]\n\
                 issuer = \"https://login.example.com/app/1\"\nclient_id = \"vk-hub\"\n\
                 client_secret_file = \"/s\"\n{role}"
            ))
            .map(|c| c.ui.unwrap().oidc.unwrap().default_role)
        };
        assert_eq!(with("").unwrap(), None);
        assert_eq!(with("default_role = \"none\"\n").unwrap(), None);
        assert_eq!(
            with("default_role = \"viewer\"\n").unwrap(),
            Some(crate::store::Role::Viewer)
        );
        assert!(with("default_role = \"operator\"\n").is_err());
        assert!(with("default_role = \"admin\"\n").is_err());
    }

    #[test]
    fn every_key_is_read_and_an_unknown_one_is_an_error() {
        let cfg = parse(
            "addr = \"0.0.0.0:9000\"\ntls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\n\
             data_dir = \"/srv/hub\"\n",
        )
        .unwrap();
        assert_eq!(cfg.addr, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(cfg.db_path(), Path::new("/srv/hub/hub.db"));
        assert_eq!(cfg.admin_socket(), Path::new("/srv/hub/admin.sock"));
        assert!(parse("tls_crt = \"/c.pem\"\n").is_err());
    }

    #[test]
    fn nodes_are_told_the_node_listener_on_the_host_the_ui_is_reached_at() {
        let tls = "tls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\ndata_dir = \"/d\"\n";
        let url = |extra: &str| parse(&format!("{tls}{extra}")).unwrap().node_url();
        let ui = "ui_addr = \"0.0.0.0:443\"\nui_url = \"https://hub.example.com\"\n";
        assert_eq!(
            url(&format!("addr = \"0.0.0.0:8443\"\n{ui}")).as_deref(),
            Some("https://hub.example.com:8443")
        );
        assert_eq!(
            url(&format!("addr = \"0.0.0.0:443\"\n{ui}")).as_deref(),
            Some("https://hub.example.com")
        );
        let v6 = "ui_addr = \"[::]:8444\"\nui_url = \"https://[2001:db8::1]:8444\"\n";
        assert_eq!(
            url(&format!("addr = \"[::]:8443\"\n{v6}")).as_deref(),
            Some("https://[2001:db8::1]:8443")
        );
        assert_eq!(
            url("addr = \"10.0.0.5:8443\"\n").as_deref(),
            Some("https://10.0.0.5:8443")
        );
        // On the UI's IP, by the UI's name, which the certificate more likely covers.
        let same_ip = "ui_addr = \"10.0.0.5:443\"\nui_url = \"https://hub.example.com\"\n";
        assert_eq!(
            url(&format!("addr = \"10.0.0.5:8443\"\n{same_ip}")).as_deref(),
            Some("https://hub.example.com:8443")
        );
        assert_eq!(
            url(&format!("addr = \"10.0.0.6:8443\"\n{same_ip}")).as_deref(),
            Some("https://10.0.0.6:8443")
        );
        // Bound everywhere, with no UI to name a host.
        assert_eq!(url("addr = \"0.0.0.0:8443\"\n"), None);
        assert_eq!(
            parse("data_dir = \"/d\"\n").unwrap().node_url().as_deref(),
            Some("http://127.0.0.1:8443")
        );
    }

    #[test]
    fn releases_are_fetched_from_virtkit_unless_configured_otherwise() {
        let source =
            |text: &str| parse(text).map(|c| c.release_source.map(|s| s.url().to_string()));
        assert_eq!(
            source("data_dir = \"/d\"\n").unwrap().as_deref(),
            Some(crate::fetch::DEFAULT_SOURCE)
        );
        assert_eq!(
            source("release_repository = \"https://ghe.example/ops/vk/\"\n")
                .unwrap()
                .as_deref(),
            Some("https://ghe.example/ops/vk")
        );
        assert_eq!(source("release_repository = \"none\"\n").unwrap(), None);
        let err = source("release_repository = \"http://github.com/a/b\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("expected https://"), "{err:#}");
    }

    #[test]
    fn the_job_history_keeps_one_to_a_million_jobs() {
        let keep =
            |extra: &str| parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.job_history);
        assert_eq!(keep("").unwrap(), None);
        assert_eq!(keep("job_history = 500\n").unwrap(), Some(500));
        for bad in ["0", "1000001", "-1"] {
            assert!(keep(&format!("job_history = {bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_failed_job_keeps_up_to_4_mib_of_output() {
        let kept = |extra: &str| {
            parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.kept_failure_output)
        };
        assert_eq!(kept("").unwrap(), crate::jobs::DEFAULT_KEPT_FAILURE_OUTPUT);
        for (size, bytes) in [
            ("0", 0),
            ("1000", 1000),
            ("256K", 256 << 10),
            ("4m", 4 << 20),
        ] {
            assert_eq!(
                kept(&format!("kept_failure_output = \"{size}\"\n")).unwrap(),
                bytes,
                "{size}"
            );
        }
        for bad in [
            "\"4097K\"",
            "\"1G\"",
            "\"-1\"",
            "\"+1K\"",
            "\"K\"",
            "\"lots\"",
            "1024",
        ] {
            assert!(
                kept(&format!("kept_failure_output = {bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn other_jobs_keep_up_to_4_mib_of_output_within_up_to_64_gib() {
        let kept = |extra: &str| {
            parse(&format!("data_dir = \"/d\"\n{extra}"))
                .map(|c| (c.kept_output, c.kept_output_total))
        };
        assert_eq!(
            kept("").unwrap(),
            (
                crate::jobs::DEFAULT_KEPT_OUTPUT,
                crate::jobs::DEFAULT_KEPT_OUTPUT_TOTAL
            )
        );
        for (extra, want) in [
            ("kept_output = \"0\"\nkept_output_total = \"0\"\n", (0, 0)),
            (
                "kept_output = \"4M\"\nkept_output_total = \"64g\"\n",
                (4 << 20, 64 << 30),
            ),
            (
                "kept_output = \"64K\"\nkept_output_total = \"512M\"\n",
                (64 << 10, 512 << 20),
            ),
        ] {
            assert_eq!(kept(extra).unwrap(), want, "{extra}");
        }
        for bad in ["\"4097K\"", "\"1G\"", "\"-1\"", "\"lots\"", "1024"] {
            assert!(kept(&format!("kept_output = {bad}\n")).is_err(), "{bad}");
        }
        for bad in ["\"65G\"", "\"1T\"", "\"-1\"", "\"lots\"", "1024"] {
            assert!(
                kept(&format!("kept_output_total = {bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_job_token_lives_60_seconds_to_7_days() {
        let max = |extra: &str| {
            parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.max_job_token.as_secs())
        };
        assert_eq!(
            max("").unwrap(),
            crate::tokens::DEFAULT_MAX_JOB_TOKEN.as_secs()
        );
        assert_eq!(max("max_job_token_secs = 60\n").unwrap(), 60);
        assert_eq!(max("max_job_token_secs = 604800\n").unwrap(), 604_800);
        assert!(max("max_job_token_secs = 59\n").is_err());
        assert!(max("max_job_token_secs = 604801\n").is_err());
    }

    #[test]
    fn the_artifact_registry_is_named_by_its_id() {
        let id = "ab".repeat(16);
        let cfg = parse(&format!(
            "data_dir = \"/d\"\n[artifacts]\nregistry = \"{id}\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.artifact_registry, Some(id));
        assert_eq!(
            parse("data_dir = \"/d\"\n").unwrap().artifact_registry,
            None
        );
        let unset = parse("data_dir = \"/d\"\n[artifacts]\n").unwrap();
        assert_eq!(unset.artifact_registry, None);
        let err =
            parse("data_dir = \"/d\"\n[artifacts]\nregistry = \"https://reg\"\n").unwrap_err();
        assert!(err.to_string().contains("a registry's ID"), "{err:#}");
        assert!(parse("data_dir = \"/d\"\n[artifacts]\nroot = \"/srv\"\n").is_err());
    }

    #[test]
    fn subjects_are_checked_at_startup() {
        let id = "0123456789abcdef0123456789abcdef";
        let subjects = |extra: &str| {
            parse(&format!(
                "data_dir = \"/d\"\n[[subject]]\ngitlab = \"{id}\"\nproject = 42\n{extra}"
            ))
            .map(|c| c.dir_subjects.len())
        };
        assert_eq!(parse("data_dir = \"/d\"\n").unwrap().dir_subjects.len(), 0);
        assert_eq!(subjects("grant = [{ dir = \"alpha:ci/\" }]\n").unwrap(), 1);
        let err = subjects("grant = [{ dir = \"alpha:{branch}/\" }]\n").unwrap_err();
        assert!(err.to_string().contains("[[subject]] 1"), "{err:#}");
    }

    #[test]
    fn egress_rules_are_off_unless_jobs_turns_them_on() {
        let on =
            |extra: &str| parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.egress_rules);
        assert!(!on("").unwrap());
        assert!(!on("[jobs]\n").unwrap());
        assert!(on("[jobs]\negress_rules = true\n").unwrap());
        assert!(on("[jobs]\negress_rule = true\n").is_err());
    }

    #[test]
    fn the_job_build_cache_is_required_only_when_jobs_says_so() {
        let on = |extra: &str| {
            parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.require_job_build_cache)
        };
        assert!(!on("").unwrap());
        assert!(!on("[jobs]\negress_rules = true\n").unwrap());
        assert!(on("[jobs]\nrequire_job_build_cache = true\n").unwrap());
    }

    #[test]
    fn image_affinity_takes_loads_per_cpu_of_0_to_2_and_0_to_1() {
        use crate::jobs::Affinity;
        let affinity =
            |extra: &str| parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.image_affinity);
        assert_eq!(affinity("").unwrap(), Affinity::default());
        let both = affinity("image_affinity_max_load = 2\nimage_affinity_max_extra_load = 1\n");
        let want = Affinity {
            max_load: 2_000_000,
            max_extra_load: 1_000_000,
        };
        assert_eq!(both.unwrap(), want);
        let off = affinity("image_affinity_max_load = 0\nimage_affinity_max_extra_load = 0.25\n");
        let want = Affinity {
            max_load: 0,
            max_extra_load: 250_000,
        };
        assert_eq!(off.unwrap(), want);
        for bad in [
            "image_affinity_max_load = 2.5",
            "image_affinity_max_load = -0.1",
            "image_affinity_max_load = nan",
            "image_affinity_max_load = \"0.5\"",
            "image_affinity_max_extra_load = 1.5",
            "image_affinity_max_extra_load = -1",
        ] {
            assert!(affinity(&format!("{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_job_is_lost_after_a_day_at_most() {
        let lost =
            |extra: &str| parse(&format!("data_dir = \"/d\"\n{extra}")).map(|c| c.job_lost_after);
        assert_eq!(lost("").unwrap(), crate::jobs::DEFAULT_LOST_AFTER);
        for secs in [1, 86_400] {
            assert_eq!(
                lost(&format!("job_lost_after_secs = {secs}\n")).unwrap(),
                std::time::Duration::from_secs(secs)
            );
        }
        for bad in ["0", "86401", "-1"] {
            assert!(
                lost(&format!("job_lost_after_secs = {bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn plain_http_is_refused_off_loopback() {
        let err = parse("addr = \"0.0.0.0:9000\"\ndata_dir = \"/d\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("cleartext"), "{err:#}");
        assert!(parse("addr = \"127.0.0.1:9000\"\ndata_dir = \"/d\"\n").is_ok());
        assert!(parse("addr = \"[::1]:9000\"\ndata_dir = \"/d\"\n").is_ok());
        assert_eq!(parse("data_dir = \"/d\"\n").unwrap().addr, DEFAULT_ADDR);
    }

    #[test]
    fn the_web_ui_is_off_unless_asked_for_and_held_to_the_same_rules() {
        assert!(parse("data_dir = \"/d\"\n").unwrap().ui.is_none());
        let ui = parse("ui_addr = \"127.0.0.1:8444\"\ndata_dir = \"/d\"\n")
            .unwrap()
            .ui
            .unwrap();
        assert_eq!(ui.url, "http://127.0.0.1:8444");
        // Plain HTTP off loopback, for the UI too.
        let err = parse("ui_addr = \"0.0.0.0:8444\"\nui_url = \"http://h:8444\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("cleartext"), "{err:#}");
        // The node listener's pair serves the UI unless it has its own; a wildcard address
        // needs the URL browsers use.
        let ui = parse(
            "addr = \"0.0.0.0:8443\"\ntls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\n\
             ui_addr = \"0.0.0.0:8444\"\nui_url = \"https://Hub.example:8444/\"\n",
        )
        .unwrap()
        .ui
        .unwrap();
        assert_eq!(ui.tls_cert.as_deref(), Some(Path::new("/c.pem")));
        assert_eq!(ui.url, "https://hub.example:8444");
        assert!(
            parse("ui_addr = \"0.0.0.0:8444\"\ntls_cert = \"/c\"\ntls_key = \"/k\"\n").is_err()
        );
        for bad in [
            "hub.example",
            "https://hub.example/ui",
            "ftp://h",
            "https://",
        ] {
            assert!(
                parse(&format!("ui_addr = \"127.0.0.1:1\"\nui_url = \"{bad}\"\n")).is_err(),
                "{bad}"
            );
        }
        assert!(parse("ui_url = \"http://127.0.0.1:1\"\n").is_err());
        // An http URL for a listener that serves TLS, its own pair or the node listener's.
        for tls in [
            "ui_tls_cert = \"/c\"\nui_tls_key = \"/k\"\n",
            "tls_cert = \"/c\"\ntls_key = \"/k\"\naddr = \"127.0.0.1:8443\"\n",
        ] {
            let err = parse(&format!(
                "ui_addr = \"127.0.0.1:8444\"\nui_url = \"http://127.0.0.1:8444\"\n{tls}"
            ))
            .unwrap_err();
            assert!(format!("{err:#}").contains("serves TLS"), "{err:#}");
        }
        // Origins as browsers write them: default ports dropped; http for loopback only.
        let url = |u: &str| parse_origin(u).map_err(|e| format!("{e:#}"));
        assert_eq!(
            url("HTTPS://Hub.example:443/").unwrap(),
            "https://hub.example"
        );
        assert_eq!(
            url("https://hub.example:08444").unwrap(),
            "https://hub.example:8444"
        );
        assert_eq!(url("http://127.0.0.1:80").unwrap(), "http://127.0.0.1");
        assert_eq!(
            url("http://127.9.0.1:8444").unwrap(),
            "http://127.9.0.1:8444"
        );
        assert_eq!(
            url("http://localhost:8444").unwrap(),
            "http://localhost:8444"
        );
        assert_eq!(url("http://[::1]:8444").unwrap(), "http://[::1]:8444");
        assert_eq!(url("https://[fd00::1]:443").unwrap(), "https://[fd00::1]");
        // IP literals as a browser writes them back, or refused when it would write them
        // otherwise.
        assert_eq!(url("https://[fd00:0::1]").unwrap(), "https://[fd00::1]");
        assert_eq!(url("http://[0:0::1]:8444").unwrap(), "http://[::1]:8444");
        for odd in [
            "https://127.1",
            "https://0x7f000001",
            "https://10.0.0.010",
            "https://a.1",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:7f00:1]",
        ] {
            assert!(url(odd).unwrap_err().contains("expected"), "{odd}");
        }
        for plain in [
            "http://hub.example",
            "http://10.0.0.1:8444",
            "http://[fd00::1]",
        ] {
            assert!(
                url(plain).unwrap_err().contains("loopback host only"),
                "{plain}"
            );
        }
        for bad in [
            "https://h:0",
            "https://h:99999",
            "https://h:x",
            "https://[::1",
            "https://h:1:2",
        ] {
            assert!(url(bad).unwrap_err().contains("expected"), "{bad}");
        }
        // The one derived from a loopback address with TLS.
        let ui = parse("ui_addr = \"127.0.0.1:443\"\nui_tls_cert = \"/c\"\nui_tls_key = \"/k\"\n")
            .unwrap()
            .ui
            .unwrap();
        assert_eq!(ui.url, "https://127.0.0.1");
    }

    const UI_HTTPS: &str = "ui_addr = \"127.0.0.1:8444\"\nui_url = \"https://hub.example\"\n\
                            ui_tls_cert = \"/c\"\nui_tls_key = \"/k\"\n";

    fn oidc(table: &str) -> Result<OidcConfig> {
        let cfg = parse(&format!(
            "{UI_HTTPS}[oidc]\nissuer = \"https://login.example.com/app/1/\"\n\
             client_id = \"vk-hub\"\nclient_secret_file = \"/s\"\n{table}"
        ))?;
        Ok(cfg.ui.unwrap().oidc.unwrap())
    }

    #[test]
    fn oidc_needs_the_web_ui_over_https() {
        let err = |r: Result<OidcConfig>| format!("{:#}", r.unwrap_err());
        let o = oidc("").unwrap();
        assert_eq!(o.issuer, "https://login.example.com/app/1");
        assert_eq!(o.client_id, "vk-hub");
        assert_eq!(o.client_secret_file, Path::new("/s"));
        assert!(parse(&format!("{UI_HTTPS}[oidc]\nissuer = \"https://i\"\n")).is_err());
        // Roles are granted with `vk-hub accounts`: lists of them here are unknown keys.
        for key in ["operators", "viewers", "admins"] {
            let e = err(oidc(&format!("{key} = [\"a@b\"]\n")));
            assert!(e.contains("unknown field"), "{key}: {e}");
        }
        // The issuer, held to vk-registry's rules.
        let issuer = |i: &str| {
            parse(&format!(
                "{UI_HTTPS}[oidc]\nissuer = \"{i}\"\nclient_id = \"c\"\n\
                 client_secret_file = \"/s\"\n"
            ))
            .map_err(|e| format!("{e:#}"))
        };
        assert!(
            issuer("http://login.example.com")
                .unwrap_err()
                .contains("must be https")
        );
        assert!(
            issuer("https://login.example.com/?a=b")
                .unwrap_err()
                .contains("base URL")
        );
        assert!(issuer("http://127.0.0.1:9000").is_ok());
        let no_client = parse(&format!(
            "{UI_HTTPS}[oidc]\nissuer = \"https://i\"\nclient_id = \"\"\n\
             client_secret_file = \"/s\"\n"
        ));
        assert!(format!("{:#}", no_client.unwrap_err()).contains("client_id"));
        // Without the web UI, or with it over plain http.
        let table = "[oidc]\nissuer = \"https://i\"\nclient_id = \"c\"\n\
                     client_secret_file = \"/s\"\n";
        let e = format!("{:#}", parse(table).unwrap_err());
        assert!(e.contains("ui_addr"), "{e}");
        let e = format!(
            "{:#}",
            parse(&format!("ui_addr = \"127.0.0.1:8444\"\n{table}")).unwrap_err()
        );
        assert!(e.contains("over https"), "{e}");
    }

    #[test]
    fn half_a_tls_pair_is_refused() {
        let cfg = parse("tls_cert = \"/c.pem\"\ndata_dir = \"/d\"\n").unwrap();
        let Err(err) = cfg.build_tls() else {
            panic!("half a TLS pair was accepted");
        };
        assert!(format!("{err:#}").contains("together"), "{err:#}");
    }
}
