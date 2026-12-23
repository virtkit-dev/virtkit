//! Read-only access to publication roots for apt, wget, browsers and mirroring scripts.
//! The HTTPS distribution listener serves all roots. Plain HTTP serves only anonymous
//! roots that opt in. With `[dist] public`, the registry listener serves roots under [`PUBLIC`].
//! See "Distribution" in `DESIGN.md`.
//!
//! Parse the raw path into a [`Target`] and check transport, host, root and key before
//! accessing the store. Otherwise a refusal could reveal which paths exist.
//! Under the shared store lock, read the directory record once and lease all chunks
//! the response needs. Release the lock before sending the response.

pub mod file;
pub mod keys;
pub mod listing;
pub mod snapshot;
pub mod stall;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderValue, LAST_MODIFIED, LOCATION, RETRY_AFTER, VARY,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode, Version};

use super::Artifacts;
use super::capabilities;
use super::dirs::{Directory, Resolved, Walk};
use super::objects::{self, Entry, FileInfo};
use super::policy::Access;
use super::rebuild::body::{self, FileReader, Opened, Waiting, Wanted};
use super::rebuild::copies::{Asker, Refused};
use crate::accounts::{Action, Scope};
use crate::{Body, ServerState, body_of, error_response};
use file::{Conditions, Outcome, Validators};
use keys::{Checked, Keys};

/// Registry path prefix for publication roots when `[dist] public` is enabled.
pub const PUBLIC: &str = "/public";

/// Whether `path` is [`PUBLIC`] itself or a path below it.
pub fn is_public_path(path: &str) -> bool {
    path == PUBLIC || path.starts_with("/public/")
}

/// Reads resolved at once on the distribution surfaces: fewer than the store's lock
/// waiters, so these readers alone never hold all of them.
pub const READ_SLOTS: usize = 32;
/// How long a read waits for a read slot and a lock waiter, the two together, before it is
/// turned away (503).
pub const READ_WAIT: Duration = Duration::from_secs(5);
/// How long a connection's peer has to take [`MIN_PROGRESS`] bytes, from when a write first
/// waits on it, before it is dropped.
pub const STALL: Duration = Duration::from_secs(60);
/// The fewest bytes a peer that keeps a write waiting takes per [`STALL`]: about 1 KiB/s.
pub const MIN_PROGRESS: u64 = 64 * 1024;
/// The longest raw request path: the encoding of the longest path a tree stores, with a
/// snapshot selector and a slash.
pub const MAX_PATH: usize = 32 * 1024;
/// Weighted slots of the file bodies being sent on the distribution surfaces.
pub const BODY_SLOTS: usize = 256;
/// One client address holds at most this share of a surface's body slots: an IPv4 address,
/// or an IPv6 /64.
pub const BODY_SLOTS_PER_CLIENT_SHARE: usize = 4;
/// A body takes one more slot per this many chunks that it reads. If the file has to be rebuilt
/// from its fold, all the chunks of the file count.
pub const BODY_WEIGHT_CHUNKS: usize = 16_384;
/// The most entries one listing shows.
pub const MAX_LISTED: usize = 65_536;
/// The most bytes of names and link targets one listing enumerates.
pub const MAX_LISTED_TEXT: usize = 4 << 20;
/// The most links one listing resolves.
pub const MAX_LISTED_LINKS: usize = 1_024;
/// The most sets one JSON listing reads the provenance of.
pub const MAX_LISTED_SETS: usize = 256;
/// The most bytes of one rendered listing.
pub const MAX_LISTING: usize = 16 << 20;
/// How long one request may work under the store lock, checked between units of work.
pub const RESOLVE_BUDGET: Duration = Duration::from_secs(10);
/// The media type of one entry's own listing row.
pub const ENTRY_INFO: &str = "application/vnd.virtkit.entry+json";
/// The media type of a directory's own description.
pub const DIR_INFO: &str = "application/vnd.virtkit.dir+json";
/// The header naming the top directory's tree an answer was read from.
pub const TREE_HEADER: &str = "x-vk-tree";
/// Capability and [`PUBLIC`] downloads share this pool, separate from [`BODY_SLOTS`].
/// Among the other registry responses, only a rebuilt copy sent to a job or a maintenance key has
/// a minimum transfer rate.
pub const REGISTRY_BODY_SLOTS: usize = 64;
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_MAX_CONNECTIONS_PER_CLIENT: usize = 64;

/// `[dist]`, as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistSpec {
    /// The HTTPS listener.
    pub addr: Option<SocketAddr>,
    /// The plain HTTP listener: anonymous roots with `http = true` only.
    pub http_addr: Option<SocketAddr>,
    /// The certificate and key of the HTTPS listener.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Configured origin for capability URLs, `https://host[:port]`.
    pub url: Option<String>,
    pub hosts: Vec<HostSpec>,
    /// The file of distribution keys.
    pub keys: Option<PathBuf>,
    pub max_connections: usize,
    pub max_connections_per_client: usize,
    /// `[[dist.alias]]`: first path segments answered as a root or a top directory.
    pub aliases: Vec<Alias>,
    /// Whether the registry's own listener serves the roots under [`PUBLIC`].
    pub public: bool,
}

/// The most `[[dist.alias]]` tables.
pub const MAX_ALIASES: usize = 64;

/// `[[dist.alias]]` maps the first path segment `from` to `root` or `root/top`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alias {
    pub from: String,
    pub root: String,
    pub top: Option<String>,
}

impl Alias {
    /// The names `from` stands for.
    fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.root.as_str()).chain(self.top.as_deref())
    }

    /// Restore `from` in the canonical target path built by [`directory_path`] or
    /// [`shown_path`]. Only replace whole path segments.
    fn as_sent(&self, path: String, encode: fn(&str) -> String) -> String {
        let prefix: String = self.names().map(|n| format!("/{}", encode(n))).collect();
        match path.strip_prefix(&prefix) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                format!("/{}{rest}", encode(&self.from))
            }
            _ => path,
        }
    }
}

/// Match the first non-empty decoded segment against `from`. Return the rewritten path
/// and matching alias, or `None` if no alias applies.
pub fn aliased<'a>(aliases: &'a [Alias], raw: &str) -> Option<(String, &'a Alias)> {
    let rest = raw.strip_prefix('/')?;
    let start = rest.len() - rest.trim_start_matches('/').len();
    let first = &rest[start..];
    let end = first.find('/').unwrap_or(first.len());
    let name = super::routes::path_decode(&first[..end])?;
    let alias = aliases.iter().find(|a| a.from == name)?;
    let mut out = String::new();
    for n in alias.names() {
        out.push('/');
        out.push_str(&href_name(n));
    }
    out.push_str(&first[end..]);
    Some((out, alias))
}

impl Default for DistSpec {
    fn default() -> Self {
        DistSpec {
            addr: None,
            http_addr: None,
            tls: None,
            url: None,
            hosts: any_host(),
            keys: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_connections_per_client: DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
            aliases: Vec::new(),
            public: false,
        }
    }
}

/// The roots requests naming host `name` see; `*` names any host, and every root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSpec {
    pub name: String,
    pub roots: Vec<String>,
}

/// The default `hosts`: every host sees every root.
pub fn any_host() -> Vec<HostSpec> {
    vec![HostSpec {
        name: "*".into(),
        roots: vec!["*".into()],
    }]
}

/// What a request may cost; tests lower it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// [`STALL`] and [`MIN_PROGRESS`].
    pub pace: stall::Pace,
    /// [`RESOLVE_BUDGET`].
    pub resolve: Duration,
    /// [`MAX_LISTED`] and the other listing caps.
    pub listing: listing::Caps,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            pace: stall::Pace {
                stall: STALL,
                min: MIN_PROGRESS,
            },
            resolve: RESOLVE_BUDGET,
            listing: listing::Caps {
                entries: MAX_LISTED,
                text: MAX_LISTED_TEXT,
                links: MAX_LISTED_LINKS,
                sets: MAX_LISTED_SETS,
                rendered: MAX_LISTING,
            },
        }
    }
}

/// The listener's state beside the store.
pub struct Dist {
    spec: DistSpec,
    keys: Option<Arc<Keys>>,
    limits: Mutex<Limits>,
    /// Snapshots and publications found in histories.
    snapshots: snapshot::Cache,
}

impl Dist {
    /// The listener `spec` configures over the roots named `roots`, its keys file read once
    /// here: an error is fatal.
    pub fn open(spec: &DistSpec, roots: impl IntoIterator<Item = String>) -> Result<Dist> {
        let keys = match &spec.keys {
            Some(path) => Some(Arc::new(Keys::load(path, roots).context("[dist] keys")?)),
            None => None,
        };
        Ok(Dist {
            spec: spec.clone(),
            keys,
            limits: Mutex::new(Limits::default()),
            snapshots: snapshot::Cache::default(),
        })
    }

    pub fn spec(&self) -> &DistSpec {
        &self.spec
    }

    /// The keys, for the reloader to keep current.
    pub fn keys(&self) -> Option<&Arc<Keys>> {
        self.keys.as_ref()
    }

    pub fn limits(&self) -> Limits {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[doc(hidden)]
    pub fn set_limits(&self, limits: Limits) {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner()) = limits;
    }

    /// Whether a request naming `host` (none for one that names none) sees `root`: the
    /// roots of the host's own entry and of the `*` entry together.
    fn visible(&self, host: Option<&str>, root: &str) -> bool {
        self.spec.hosts.iter().any(|h| {
            (h.name == "*" || Some(h.name.as_str()) == host)
                && h.roots.iter().any(|r| r == "*" || r == root)
        })
    }
}

/// What a request names, read from its raw path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Icon,
    /// `/`: the roots the request may read.
    Index {
        slash: bool,
    },
    /// `/<root>/`: its top directories.
    Root {
        root: String,
        slash: bool,
    },
    /// `/<root>/<top>/[@sha256:<hex>/]<names>`.
    Path {
        root: String,
        top: String,
        snapshot: Option<String>,
        names: Vec<String>,
        slash: bool,
    },
    /// `/c/<handle>/<names>`.
    Capability {
        handle: String,
        names: Vec<String>,
        slash: bool,
    },
}

/// What every listing row's icon is: a transparent 1×1 GIF.
const ICON: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// The digest a raw segment selects a snapshot by: `@sha256:` and 64 lowercase hex digits,
/// unencoded.
fn selector(raw: &str) -> Option<String> {
    let hex = raw.strip_prefix("@sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| format!("sha256:{hex}"))
}

/// The target of the raw (still percent-encoded) path `raw`, or the status refusing it: 414
/// past [`MAX_PATH`]; 400 for a segment that does not decode to a name, `.` and `..`
/// included, so a path is never normalized; 404 for what names nothing the listener serves.
/// Empty segments are dropped (`a//b` is `a/b`), but for the handle of a capability, which is
/// the raw segment right after `/c/`, as logs leave it out. The empty path, [`PUBLIC`]
/// without its slash, is the index without its slash.
pub fn parse(raw: &str) -> Result<Target, StatusCode> {
    if raw.len() > MAX_PATH {
        return Err(StatusCode::URI_TOO_LONG);
    }
    if raw.is_empty() {
        return Ok(Target::Index { slash: false });
    }
    let Some(rest) = raw.strip_prefix('/') else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut segments: Vec<&str> = rest.split('/').collect();
    let slash = segments.len() > 1 && segments.last() == Some(&"");
    if slash {
        segments.pop();
    }
    let handle = capabilities::is_path(raw).then(|| {
        let handle = segments.get(1).copied().unwrap_or("");
        segments.drain(..segments.len().min(2));
        handle
    });
    segments.retain(|s| !s.is_empty());
    let mut names = Vec::with_capacity(segments.len());
    for s in &segments {
        match super::routes::path_decode(s) {
            Some(name) if objects::valid_name(&name) => names.push(name),
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    if let Some(handle) = handle {
        if !capabilities::well_formed(handle) {
            return Err(StatusCode::NOT_FOUND);
        }
        return Ok(Target::Capability {
            handle: handle.to_string(),
            names,
            slash,
        });
    }
    let Some(first) = names.first() else {
        return Ok(Target::Index { slash: true });
    };
    match first.as_str() {
        "c" => Err(StatusCode::NOT_FOUND),
        "icons" => match (&names[1..], slash) {
            ([icon], false) if icon == "folder.gif" || icon == "unknown.gif" => Ok(Target::Icon),
            _ => Err(StatusCode::NOT_FOUND),
        },
        root if !vk_hub_proto::token::valid_root_name(root) => Err(StatusCode::NOT_FOUND),
        _ if names.len() == 1 => Ok(Target::Root {
            root: names.remove(0),
            slash,
        }),
        root => {
            let top = &names[1];
            if vk_hub_proto::token::publication_repository(root, top).is_none() {
                return Err(StatusCode::NOT_FOUND);
            }
            let snapshot = segments.get(2).and_then(|s| selector(s));
            let mut names = names.into_iter();
            let (root, top) = (
                names.next().unwrap_or_default(),
                names.next().unwrap_or_default(),
            );
            if snapshot.is_some() {
                names.next();
            }
            Ok(Target::Path {
                root,
                top,
                snapshot,
                names: names.collect(),
                slash,
            })
        }
    }
}

/// A name as a URL path segment: `A-Za-z0-9-._~+` as they are, every other byte
/// percent-encoded.
pub fn href_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~+".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The canonical path of `target`, a directory, with its slash: each name encoded again,
/// a snapshot selector as it is. Built from names, never from the raw path, so it starts
/// with one `/` and a name: no raw `//host/…` becomes a redirect to another host.
fn directory_path(target: &Target) -> String {
    let mut parts: Vec<String> = Vec::new();
    let names = match target {
        Target::Index { .. } => return "/".to_string(),
        Target::Icon => &Vec::new(),
        Target::Root { root, .. } => {
            parts.push(href_name(root));
            &Vec::new()
        }
        Target::Path {
            root,
            top,
            snapshot,
            names,
            ..
        } => {
            parts.push(href_name(root));
            parts.push(href_name(top));
            if let Some(s) = snapshot {
                parts.push(format!("@{s}"));
            }
            names
        }
        Target::Capability { handle, names, .. } => {
            parts.push("c".into());
            parts.push(handle.clone());
            names
        }
    };
    parts.extend(names.iter().map(|n| href_name(n)));
    format!("/{}/", parts.join("/"))
}

/// A request that names no host, or more than one, or one that is no host.
#[derive(Debug, PartialEq, Eq)]
pub struct BadHost;

/// Normalize the absolute-form authority or, if absent, the `Host` header. Strip
/// the port and trailing dot, lowercase names and canonicalize IPv6 without brackets.
/// Without an authority, reject malformed or duplicate `Host` headers and require
/// one for HTTP/1.1. HTTP/1.0 may omit it (`None`).
pub fn request_host<B>(req: &Request<B>) -> Result<Option<String>, BadHost> {
    let raw = match req.uri().authority() {
        Some(a) => a.as_str().to_string(),
        None => {
            let mut hosts = req.headers().get_all(hyper::header::HOST).iter();
            match (hosts.next(), hosts.next()) {
                (Some(h), None) => h.to_str().map_err(|_| BadHost)?.to_string(),
                (None, _) if req.version() <= Version::HTTP_10 => return Ok(None),
                _ => return Err(BadHost),
            }
        }
    };
    normal_host(&raw).map(Some).ok_or(BadHost)
}

pub(crate) fn normal_host(raw: &str) -> Option<String> {
    if raw.contains('@') {
        return None;
    }
    // A TCP port: 1 to 65535, in digits.
    let port_ok = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|p| p > 0)
    };
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(port_ok) {
            return None;
        }
        return ip.parse::<Ipv6Addr>().ok().map(|ip| ip.to_string());
    }
    let (host, port) = match raw.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (raw, None),
    };
    if port.is_some_and(|p| !port_ok(p)) {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Whether `name` may name a host in `[dist] hosts`: `*`, a lowercase DNS name, or an IP
/// address in its canonical text, IPv6 unbracketed.
pub fn valid_host_name(name: &str) -> bool {
    if name == "*" {
        return true;
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return ip.to_string() == name;
    }
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// How an admitted request's answers may be cached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// The icons.
    Static,
    /// An anonymous root's.
    Public,
    /// A key root's.
    Private,
    /// A capability's: never stored.
    Capability,
}

/// Access granted by the registry credential under [`PUBLIC`].
/// Distribution keys work only on the distribution listener.
#[derive(Clone, Debug)]
pub enum Reader {
    /// No valid credential. Only anonymous roots are readable.
    Nobody,
    /// A signed-in session, which reads every repository, or the shared secret.
    All,
    /// An API key's scopes, checked as in `accounts::authorize`.
    Scoped(Vec<Scope>),
}

impl Reader {
    /// Check read access to `publish/<root>` for the root listing or
    /// `publish/<root>/<top>` for a top directory's contents.
    fn reads(&self, repo: &str) -> bool {
        match self {
            Reader::Nobody => false,
            Reader::All => true,
            Reader::Scoped(scopes) => scopes.iter().any(|s| s.allows(Action::Read, repo)),
        }
    }
}

/// Where the request arrived and how to authenticate it.
pub enum Mount {
    /// The distribution listener, over TLS when `secure`.
    Listener { secure: bool },
    /// The registry resolves `reader` for [`PUBLIC`]. For key roots, `login`
    /// supplies the response when the request lacks a valid credential.
    Public {
        reader: Reader,
        login: Box<dyn FnOnce() -> Response<Body> + Send>,
    },
}

/// The listener determines the response's path prefix and file body slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    Listener,
    Public,
}

impl Via {
    /// Path prefix for publication roots.
    fn base(self) -> &'static str {
        match self {
            Via::Listener => "",
            Via::Public => PUBLIC,
        }
    }

    /// [`PUBLIC`] and capability downloads share the registry listener's slots.
    fn slots(self, a: &Artifacts) -> &Arc<BodySlots> {
        match self {
            Via::Listener => &a.body_slots,
            Via::Public => &a.registry_body_slots,
        }
    }
}

/// Whether a request for `target` is served, decided before anything is read, on the
/// listener's transport (`secure`), the request's `host`, the root and the key its
/// `Authorization` header presents: never on the path below the root, the representation,
/// the method, a snapshot, a range or a condition. The icons and capabilities take no host:
/// a capability's handle is its whole credential, and only over HTTPS.
pub fn admit(
    a: &Artifacts,
    dist: &Dist,
    secure: bool,
    host: Option<&str>,
    target: &Target,
    headers: &hyper::HeaderMap,
) -> Result<Admitted, Response<Body>> {
    let root = match target {
        Target::Icon => return Ok(Admitted::Static),
        Target::Capability { .. } if secure => return Ok(Admitted::Capability),
        Target::Capability { .. } => return Err(not_found()),
        // `route` admits the index itself, by what it lists.
        Target::Index { .. } => return Err(not_found()),
        Target::Root { root, .. } | Target::Path { root, .. } => root,
    };
    if !dist.visible(host, root) {
        return Err(not_found());
    }
    let Some(policies) = a.publish_root(root) else {
        return Err(not_found());
    };
    let anonymous = policies.access == Access::Anonymous;
    if !secure {
        // Plain HTTP serves anonymous `http` roots only, and never reads a credential.
        return if anonymous && policies.http {
            Ok(Admitted::Public)
        } else {
            Err(not_found())
        };
    }
    if anonymous {
        return Ok(Admitted::Public);
    }
    let set = match dist.keys.as_ref().map(|k| k.fresh()) {
        None => return Err(challenge()),
        Some(None) => return Err(unavailable("the distribution keys are not current")),
        Some(Some(set)) => set,
    };
    let Some(key) = keys::presented(headers) else {
        return Err(challenge());
    };
    match set.check(&key, root) {
        Checked::Admitted(_) => Ok(Admitted::Private),
        Checked::Denied => Err(error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "this key does not read this root",
        )),
        Checked::Unknown => Err(challenge()),
    }
}

/// As in [`admit`], check the root's visibility to the host before checking access.
/// Under [`PUBLIC`], anonymous roots need no credentials. Key roots require repository
/// read access. Call `login` for missing credentials and hide out-of-scope roots with
/// a 404, as `/browse` does for repositories. Capabilities have a separate route.
fn admit_public(
    a: &Artifacts,
    dist: &Dist,
    host: Option<&str>,
    target: &Target,
    reader: &Reader,
    login: Box<dyn FnOnce() -> Response<Body> + Send>,
) -> Result<Admitted, Response<Body>> {
    let (root, repo) = match target {
        Target::Icon => return Ok(Admitted::Static),
        Target::Capability { .. } => return Err(not_found()),
        // `route` admits the index itself, by what it lists.
        Target::Index { .. } => return Err(not_found()),
        Target::Root { root, .. } => (root, format!("publish/{root}")),
        Target::Path { root, top, .. } => {
            match vk_hub_proto::token::publication_repository(root, top) {
                Some(repo) => (root, repo),
                None => return Err(not_found()),
            }
        }
    };
    if !dist.visible(host, root) {
        return Err(not_found());
    }
    let Some(policies) = a.publish_root(root) else {
        return Err(not_found());
    };
    if policies.access == Access::Anonymous {
        return Ok(Admitted::Public);
    }
    match reader {
        _ if reader.reads(&repo) => Ok(Admitted::Private),
        Reader::Nobody => Err(login()),
        _ => Err(not_found()),
    }
}

/// The roots the index lists: those visible to `host` that a request on `mount` reads with
/// what it presents. A key root is left out, never challenged, when the request cannot read
/// it, and the index takes no credential of its own: so it shows no root a request could not
/// open.
fn listed_roots(
    a: &Artifacts,
    dist: &Dist,
    host: Option<&str>,
    mount: &Mount,
    headers: &hyper::HeaderMap,
) -> Vec<String> {
    let key = match mount {
        Mount::Listener { secure: true } => {
            keys::presented(headers).and_then(|key| Some((key, dist.keys.as_ref()?.fresh()?)))
        }
        _ => None,
    };
    a.publish_roots()
        .filter(|p| dist.visible(host, &p.name))
        .filter(|p| {
            let anonymous = p.access == Access::Anonymous;
            match mount {
                Mount::Listener { secure: false } => anonymous && p.http,
                _ if anonymous => true,
                Mount::Listener { secure: true } => key.as_ref().is_some_and(|(key, set)| {
                    matches!(set.check(key, &p.name), Checked::Admitted(_))
                }),
                Mount::Public { reader, .. } => reader.reads(&format!("publish/{}", p.name)),
            }
        })
        .map(|p| p.name.clone())
        .collect()
}

pub(crate) fn not_found() -> Response<Body> {
    error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "no such path")
}

/// 405, naming the methods the listener takes.
pub(crate) fn not_allowed() -> Response<Body> {
    let mut resp = error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "UNSUPPORTED",
        "only GET and HEAD are served here",
    );
    resp.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

fn challenge() -> Response<Body> {
    let mut resp = error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "this root takes a distribution key",
    );
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"vk-registry\", charset=\"UTF-8\""),
    );
    resp
}

/// 503 with a `Retry-After` of a second.
pub(crate) fn unavailable(message: &str) -> Response<Body> {
    unavailable_for("1", message)
}

/// 503 with a `Retry-After` of `seconds`.
fn unavailable_for(seconds: &'static str, message: &str) -> Response<Body> {
    let mut resp = error_response(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", message);
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static(seconds));
    resp
}

fn refused_path(status: StatusCode) -> Response<Body> {
    match status {
        StatusCode::URI_TOO_LONG => {
            error_response(status, "NAME_INVALID", "the request path is too long")
        }
        StatusCode::BAD_REQUEST => error_response(
            status,
            "NAME_INVALID",
            "the request path is not a path of names",
        ),
        _ => not_found(),
    }
}

/// Serve publication roots on `mount`. Log internal errors without capability handles
/// and return 500. Apply cache policy and capability privacy headers here.
pub(crate) async fn handle(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    mount: Mount,
) -> Response<Body> {
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let has_body = !hyper::body::Body::is_end_stream(req.body());
    let public = matches!(mount, Mount::Public { .. });
    let (mut resp, admitted) = match route(req, &state, mount).await {
        Ok(answered) => answered,
        Err(e) => {
            if crate::accounts::is_handed_over_error(&e) {
                // As on other registry routes, close the connection so the client
                // reconnects to the new release.
                let resp = if public {
                    crate::updating()
                } else {
                    unavailable("the registry is handing over; retry")
                };
                (resp, None)
            } else {
                let logged = capabilities::logged(&path);
                eprintln!("vk-registry: distribution: {method} {logged}: {e:#}");
                (
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "INTERNAL",
                        "internal error (details in the server log)",
                    ),
                    None,
                )
            }
        }
    };
    cache(&mut resp, admitted);
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if capabilities::is_path(&path) {
        capabilities::private(&mut resp);
        // Its listings are negotiated as a root's are.
        resp.headers_mut()
            .insert(VARY, HeaderValue::from_static("Accept"));
    }
    crate::closing_after_refusal(resp, has_body)
}

/// What a cache may keep of an answer: an admitted root's answers are revalidated every
/// time, so a revocation or a removed path takes effect through any cache; the icons keep a
/// day; every other answer, a refusal or an error, is not stored.
fn cache(resp: &mut Response<Body>, admitted: Option<Admitted>) {
    let revalidated = matches!(
        resp.status().as_u16(),
        200 | 206 | 301 | 304 | 410 | 412 | 416
    );
    let value = match admitted {
        Some(Admitted::Static) if resp.status() == StatusCode::OK => "public, max-age=86400",
        Some(Admitted::Public) if revalidated => "no-cache",
        Some(Admitted::Private) if revalidated => "private, no-cache",
        _ => "no-store",
    };
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(value));
    if matches!(admitted, Some(Admitted::Public | Admitted::Private)) {
        headers.insert(VARY, HeaderValue::from_static("Accept"));
    }
}

async fn route(
    req: Request<Incoming>,
    state: &Arc<ServerState>,
    mount: Mount,
) -> Result<(Response<Body>, Option<Admitted>)> {
    let head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => return Ok((not_allowed(), None)),
    };
    let via = match mount {
        Mount::Listener { .. } => Via::Listener,
        Mount::Public { .. } => Via::Public,
    };
    // Enforce MAX_PATH on the original path too. Parsing and admission use the target
    // so aliases grant exactly the same access as direct requests. Only the
    // distribution listener expands aliases.
    let raw = match via {
        Via::Listener => req.uri().path(),
        Via::Public => req.uri().path().strip_prefix(PUBLIC).unwrap_or_default(),
    };
    let aliases = match via {
        Via::Listener => state
            .store
            .artifacts()
            .and_then(|a| a.dist.as_ref())
            .map_or(&[][..], |d| &d.spec.aliases[..]),
        Via::Public => &[][..],
    };
    let (parsed, alias) = match aliased(aliases, raw) {
        Some(_) if raw.len() > MAX_PATH => (Err(StatusCode::URI_TOO_LONG), None),
        Some((rewritten, a)) => (parse(&rewritten), Some(a)),
        None => (parse(raw), None),
    };
    let target = match parsed {
        Ok(t) => t,
        Err(status) => return Ok((refused_path(status), None)),
    };
    let Some(a) = state.store.artifacts().cloned() else {
        return Ok((not_found(), None));
    };
    let Some(dist) = a.dist.as_ref() else {
        return Ok((not_found(), None));
    };
    if via == Via::Public && !dist.spec.public {
        return Ok((not_found(), None));
    }
    let host = match &target {
        Target::Index { .. } | Target::Root { .. } | Target::Path { .. } => {
            match request_host(&req) {
                Ok(h) => h,
                Err(BadHost) => {
                    return Ok((
                        error_response(StatusCode::BAD_REQUEST, "UNSUPPORTED", "bad Host"),
                        None,
                    ));
                }
            }
        }
        Target::Icon | Target::Capability { .. } => None,
    };
    let listed = match &target {
        Target::Index { slash: true } => {
            listed_roots(&a, dist, host.as_deref(), &mount, req.headers())
        }
        _ => Vec::new(),
    };
    let admitted = match mount {
        // Listing a key root makes the page the reader's own.
        _ if matches!(target, Target::Index { .. }) => Ok(
            if listed.iter().any(|r| {
                a.publish_root(r)
                    .is_some_and(|p| p.access != Access::Anonymous)
            }) {
                Admitted::Private
            } else {
                Admitted::Public
            },
        ),
        Mount::Listener { secure } => {
            admit(&a, dist, secure, host.as_deref(), &target, req.headers())
        }
        Mount::Public { reader, login } => {
            admit_public(&a, dist, host.as_deref(), &target, &reader, login)
        }
    };
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok((refusal, None)),
    };
    let conditions = Conditions::of(req.headers());
    let accept: Vec<String> = req
        .headers()
        .get_all(ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let limits = dist.limits();
    let peer = Peer::of(&req);
    let answer = Answer {
        target: &target,
        query: req.uri().query(),
        head,
        conditions: &conditions,
        limits: &limits,
        alias,
        via,
    };
    let resp = match &target {
        Target::Icon => icon(head)?,
        Target::Capability { .. } => {
            through_capability(&a, &answer, accept, Listings::Yes, peer).await?
        }
        Target::Index { slash: false } | Target::Root { slash: false, .. } => {
            redirect(&target, req.uri().query(), alias, via)?
        }
        Target::Index { slash: true } => {
            let rep = listing::representation(accept.iter().map(String::as_str), false);
            let found = Render::of(&target, &limits, alias, via).apply(index(listed, rep))?;
            respond(found, None, &answer)?
        }
        Target::Root { root, slash: true } => {
            let rep = listing::representation(accept.iter().map(String::as_str), false);
            let root = root.clone();
            let render = Render::of(&target, &limits, alias, via);
            let rendered = move |found| render.apply(found);
            match blocking(&a, move |a| tops(a, &root, rep, &limits), rendered).await? {
                None => unavailable("too many reads at once: try again"),
                Some(found) => respond(found, None, &answer)?,
            }
        }
        Target::Path {
            root,
            top,
            snapshot,
            names,
            slash,
        } => {
            let ask = Ask {
                dir: Directory::Publish {
                    root: root.clone(),
                    top: top.clone(),
                },
                snapshot: snapshot.clone(),
                names: names.clone(),
                slash: *slash,
                head,
                conditions: conditions.clone(),
                accept,
                want: snapshot::Want::of_query(req.uri().query()),
                limits,
                peer,
                via,
            };
            let peer = ask.peer.clone();
            let render = Render::of(&target, &limits, alias, via);
            let rendered = move |(found, base)| Ok((render.apply(found)?, base));
            match blocking(&a, move |a| resolve(a, ask), rendered).await? {
                None => unavailable("too many reads at once: try again"),
                Some((found, base)) => respond(found.whole(&peer).await?, base.as_ref(), &answer)?,
            }
        }
    };
    Ok((resp, Some(admitted)))
}

/// Whether a capability URL lists the directories it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listings {
    /// On the distribution listener over HTTPS.
    Yes,
    /// On the registry's own listener: a directory is not found.
    No,
}

/// Serve files at `GET`/`HEAD /c/<handle>/<path>` on the registry listener. The handle
/// authenticates the request. Use the distribution listener's path, range and condition
/// rules, but return 404 for directories. The caller adds [`capabilities::private`]
/// headers to every response.
pub(crate) async fn capability(
    store: &crate::Store,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let Some(a) = store.artifacts().cloned() else {
        return Ok(not_found());
    };
    let head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => return Ok(not_allowed()),
    };
    let target = match parse(req.uri().path()) {
        Ok(t @ Target::Capability { .. }) => t,
        Ok(_) => return Ok(not_found()),
        Err(status) => return Ok(refused_path(status)),
    };
    let conditions = Conditions::of(req.headers());
    let limits = a.dist.as_ref().map(Dist::limits).unwrap_or_default();
    let answer = Answer {
        target: &target,
        query: req.uri().query(),
        head,
        conditions: &conditions,
        limits: &limits,
        alias: None,
        via: Via::Listener,
    };
    let peer = Peer::of(&req);
    let mut resp = through_capability(&a, &answer, Vec::new(), Listings::No, peer).await?;
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Ok(resp)
}

/// What a capability URL answers: the tree its handle reads, links followed inside it, read
/// with the shared read slots.
async fn through_capability(
    a: &Arc<Artifacts>,
    answer: &Answer<'_>,
    accept: Vec<String>,
    listings: Listings,
    peer: Peer,
) -> Result<Response<Body>> {
    let Target::Capability {
        handle,
        names,
        slash,
    } = answer.target
    else {
        unreachable!("a capability's target");
    };
    let ask = CapabilityAsk {
        handle: handle.clone(),
        names: names.clone(),
        slash: *slash,
        head: answer.head,
        conditions: answer.conditions.clone(),
        accept,
        limits: *answer.limits,
        listings,
        peer,
    };
    let peer = ask.peer.clone();
    let render = Render::of(answer.target, answer.limits, None, Via::Listener);
    let rendered = move |found| render.apply(found);
    Ok(
        match blocking(a, move |a| resolve_capability(a, ask), rendered).await? {
            None => unavailable("too many reads at once: try again"),
            Some(found) => respond(found.whole(&peer).await?, None, answer)?,
        },
    )
}

/// A request through a capability URL, as resolution takes it.
struct CapabilityAsk {
    handle: String,
    names: Vec<String>,
    slash: bool,
    head: bool,
    conditions: Conditions,
    accept: Vec<String>,
    limits: Limits,
    listings: Listings,
    peer: Peer,
}

/// Resolve `ask` under the store lock shared: the capability's tree, the path in it, and a
/// listing without provenance, which a capability does not lend.
fn resolve_capability(a: &Arc<Artifacts>, ask: CapabilityAsk) -> Result<Found> {
    // From before the store lock is waited for: the lookup and the walk spend it too.
    let budget = listing::Budget::new(ask.limits.resolve);
    let shared = a.store.lock_shared()?;
    let Some(tree) = a.capability(&ask.handle, vk_peer::now_secs())? else {
        return Ok(Found::Missing);
    };
    let entry = match a.walk(&tree, &ask.names.join("/"))? {
        Walk::Found(Resolved::Dir(_), _) if ask.listings == Listings::No => {
            return Ok(Found::Missing);
        }
        Walk::Found(Resolved::Dir(dir), resolved) if ask.slash => {
            let rep = listing::representation(ask.accept.iter().map(String::as_str), false);
            let caps = &ask.limits.listing;
            return Ok(
                match listing::rows(a, &tree, &ask.names, &resolved, &dir, caps, &budget, false)? {
                    Ok((rows, partial)) => Found::Listing {
                        head: serde_json::Map::new(),
                        rows,
                        partial,
                        rep,
                    },
                    Err(r) => Found::Refused(r),
                },
            );
        }
        Walk::Found(Resolved::Dir(_), _) => return Ok(Found::Redirect),
        Walk::Found(Resolved::File(_), _) if ask.slash => return Ok(Found::Missing),
        Walk::Found(Resolved::File(entry), _) => entry,
        Walk::Missing | Walk::Escapes => return Ok(Found::Missing),
    };
    let slots = match ask.listings {
        Listings::Yes => &a.body_slots,
        Listings::No => &a.registry_body_slots,
    };
    file(
        a,
        &shared,
        entry,
        true,
        ask.head,
        &ask.conditions,
        slots,
        &ask.peer,
    )
}

/// What answering a resolved request takes from the request.
struct Answer<'a> {
    target: &'a Target,
    query: Option<&'a str>,
    head: bool,
    conditions: &'a Conditions,
    limits: &'a Limits,
    /// The alias the request named, if any: a redirect and a page's title keep its name.
    alias: Option<&'a Alias>,
    via: Via,
}

fn icon(head: bool) -> Result<Response<Body>> {
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "image/gif")
        .header(CONTENT_LENGTH, ICON.len())
        .body(body_of(if head {
            Bytes::new()
        } else {
            Bytes::from_static(ICON)
        }))?)
}

fn redirect(
    target: &Target,
    query: Option<&str>,
    alias: Option<&Alias>,
    via: Via,
) -> Result<Response<Body>> {
    let mut location = directory_path(target);
    if let Some(a) = alias {
        location = a.as_sent(location, href_name);
    }
    location.insert_str(0, via.base());
    if let Some(q) = query {
        location.push('?');
        location.push_str(q);
    }
    Ok(Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(LOCATION, location)
        .header(CONTENT_LENGTH, 0)
        .body(body_of(Bytes::new()))?)
}

/// When a listing past its budget was last logged, in seconds since the epoch.
static TOO_LARGE_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 501 for a directory past what a listing shows, logged once a minute at most.
fn too_large(target: &Target) -> Response<Body> {
    use std::sync::atomic::Ordering;
    let now = vk_peer::now_secs();
    let last = TOO_LARGE_LOGGED.load(Ordering::Relaxed);
    if now >= last + 60
        && TOO_LARGE_LOGGED
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let shown = match target {
            Target::Capability { .. } => "/c/…".to_string(),
            t => directory_path(t),
        };
        eprintln!("vk-registry: distribution: {shown} holds more than a listing shows");
    }
    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "UNSUPPORTED",
        "this directory holds more than a listing shows",
    )
}

/// Run `f` on the blocking pool once it holds a read slot and one of the store's lock
/// waiters, both waited for under one [`READ_WAIT`] deadline: `None` past it. Both are held
/// while `f` resolves, the read slot alone while `then` renders what it resolved, and
/// neither while a body is sent; a request dropped while it waits holds neither.
pub(crate) async fn blocking<T, U: Send + 'static>(
    a: &Arc<Artifacts>,
    f: impl FnOnce(&Arc<Artifacts>) -> Result<T> + Send + 'static,
    then: impl FnOnce(T) -> Result<U> + Send + 'static,
) -> Result<Option<U>> {
    let slots = Arc::clone(&a.read_slots);
    let taken = tokio::time::timeout(READ_WAIT, async {
        let slot = slots.acquire_owned().await?;
        let waiter = a.store.lock_waiter().await?;
        anyhow::Ok((slot, waiter))
    })
    .await;
    let Ok(permits) = taken else {
        return Ok(None);
    };
    let permits = permits?;
    let a = Arc::clone(a);
    let resolved = tokio::task::spawn_blocking(move || {
        let (slot, waiter) = permits;
        let resolved = f(&a);
        drop(waiter);
        let _slot = slot;
        then(resolved?)
    })
    .await
    .context("a distribution read did not complete")??;
    Ok(Some(resolved))
}

/// A request for a path of a publication directory, as resolution takes it.
struct Ask {
    dir: Directory,
    snapshot: Option<String>,
    names: Vec<String>,
    slash: bool,
    head: bool,
    conditions: Conditions,
    /// The `Accept` field values.
    accept: Vec<String>,
    /// The publication directory information asks after, if the query is well formed.
    want: Result<Option<snapshot::Want>, &'static str>,
    limits: Limits,
    peer: Peer,
    via: Via,
}

/// The tree of a publication directory a request reads in, from one read of its record.
struct Base {
    tree: objects::ObjectRef,
    /// The record's current tree.
    current: bool,
    /// When it was superseded, for a tree that no longer is current.
    superseded: Option<u64>,
    /// Whether the URL names the tree: its bytes never change.
    immutable: bool,
}

/// What a request resolved to.
enum Found {
    /// A file, and what the request gets of it; the body leased only for a GET that sends
    /// bytes.
    File {
        entry: Box<Entry>,
        info: FileInfo,
        outcome: Outcome,
        body: Option<Box<FileReader>>,
    },
    /// A file being rebuilt. The GET is answered once the whole file is rebuilt.
    Waiting {
        entry: Box<Entry>,
        info: FileInfo,
        outcome: Outcome,
        waiting: Waiting,
    },
    /// A revoked file.
    Gone,
    /// A directory asked without its slash.
    Redirect,
    /// A directory's listing, its JSON members before the entries, and whether some rows go
    /// without their provenance.
    Listing {
        head: serde_json::Map<String, serde_json::Value>,
        rows: Vec<listing::Row>,
        partial: bool,
        rep: listing::Rep,
    },
    /// A directory's own description.
    DirInfo(serde_json::Value),
    /// A listing, a directory's description or an entry's row, rendered: its bytes, their
    /// sha256 as an `ETag`, and its media type, an HTML page's or not.
    Memory {
        body: Bytes,
        etag: String,
        content_type: &'static str,
        html: bool,
    },
    /// A query that asks nothing a directory answers.
    BadQuery(&'static str),
    /// One entry's own row.
    Entry(Box<listing::Row>),
    /// A listing not built.
    Refused(listing::Refused),
    Missing,
    /// No body slot was free.
    Busy,
    /// The file cannot be rebuilt now. Holds the seconds to wait before asking again, then the
    /// reason.
    NotRebuilt(&'static str, &'static str),
}

impl Found {
    /// If the file is being rebuilt, wait until it is whole. The body then holds `peer`'s watch, if
    /// there is one.
    async fn whole(self, peer: &Peer) -> Result<Found> {
        let Found::Waiting {
            entry,
            info,
            outcome,
            waiting,
        } = self
        else {
            return Ok(self);
        };
        match waiting.reader().await {
            Ok(reader) => Ok(Found::File {
                entry,
                info,
                outcome,
                body: Some(Box::new(reader.holding(peer.watched()))),
            }),
            Err(why) => not_rebuilt(why),
        }
    }
}

/// About how long a rebuild takes, in seconds.
const REBUILD_RETRY_AFTER: &str = "10";

/// What a request gets when the file had to be rebuilt and there is no copy to send.
fn not_rebuilt(why: Refused) -> Result<Found> {
    Ok(match why {
        Refused::Unpaid => Found::Busy,
        Refused::Busy => Found::NotRebuilt(REBUILD_RETRY_AFTER, crate::artifacts::rebuild::BUSY),
        Refused::Changed | Refused::HandingOver => {
            Found::NotRebuilt("1", crate::artifacts::rebuild::CHANGED)
        }
        Refused::Revoked => Found::Gone,
        Refused::TooLarge(why) | Refused::Failed(why) => anyhow::bail!("{why}"),
    })
}

/// Read the record and clock once under the shared store lock. Select the tree, follow
/// links within it and read listing rows or check file conditions and lease the body
/// before releasing the lock. Return the selected tree for the response header.
fn resolve(a: &Arc<Artifacts>, ask: Ask) -> Result<(Found, Option<Base>)> {
    let dist = a.dist.as_ref().context("no distribution listener")?;
    // From before the store lock is waited for: reading the record spends it too.
    let budget = listing::Budget::new(ask.limits.resolve);
    let shared = a.store.lock_shared()?;
    let now = vk_peer::now_secs();
    let Some((record_digest, record)) = a.current(&ask.dir)? else {
        return Ok((Found::Missing, None));
    };
    let repo = ask.dir.repository()?;
    let read = |r: &objects::ObjectRef| objects::parse_history(&a.object(r)?);
    let base = match &ask.snapshot {
        None => Base {
            tree: record.current.clone(),
            current: true,
            superseded: None,
            immutable: false,
        },
        Some(digest) => match snapshot::select(
            &dist.snapshots,
            &repo,
            &record_digest,
            &record,
            digest,
            now,
            &budget,
            read,
        )? {
            snapshot::Scan::Found(f) => Base {
                tree: f.tree,
                current: f.superseded.is_none(),
                superseded: f.superseded,
                immutable: true,
            },
            snapshot::Scan::None => return Ok((Found::Missing, None)),
            snapshot::Scan::OutOfTime => {
                return Ok((Found::Refused(listing::Refused::OutOfTime), None));
            }
        },
    };
    let found = (|| {
        let tree = &base.tree;
        let accept = || ask.accept.iter().map(String::as_str);
        if !ask.slash && !ask.names.is_empty() && listing::wants_entry_info(accept()) {
            return entry_info(a, tree, &ask.names);
        }
        let entry = match a.walk(tree, &ask.names.join("/"))? {
            Walk::Found(Resolved::Dir(dir), resolved) if ask.slash => {
                let rep = listing::representation(accept(), true);
                let head = dir_head(&ask, &base, now);
                if rep == listing::Rep::DirInfo {
                    let want = match &ask.want {
                        Ok(want) => want,
                        Err(why) => return Ok(Found::BadQuery(why)),
                    };
                    let mut info = head;
                    if let Some(want) = want {
                        let published = snapshot::published(
                            &dist.snapshots,
                            &repo,
                            &record_digest,
                            &record,
                            want,
                            now,
                            &budget,
                            read,
                        )?;
                        match published {
                            snapshot::Scan::Found(f) => {
                                // Only a tree holding the asked directory vouches for it.
                                let names = ask.names.join("/");
                                if let Walk::Found(Resolved::Dir(_), _) = a.walk(&f.tree, &names)? {
                                    info.insert("published".into(), publication(&ask, &f, now));
                                }
                            }
                            snapshot::Scan::None => {}
                            snapshot::Scan::OutOfTime => {
                                return Ok(Found::Refused(listing::Refused::OutOfTime));
                            }
                        }
                    }
                    return Ok(Found::DirInfo(serde_json::Value::Object(info)));
                }
                let caps = &ask.limits.listing;
                let json = rep == listing::Rep::Json;
                return Ok(
                    match listing::rows(a, tree, &ask.names, &resolved, &dir, caps, &budget, json)?
                    {
                        Ok((rows, partial)) => Found::Listing {
                            head,
                            rows,
                            partial,
                            rep,
                        },
                        Err(r) => Found::Refused(r),
                    },
                );
            }
            Walk::Found(Resolved::Dir(_), _) => return Ok(Found::Redirect),
            Walk::Found(Resolved::File(_), _) if ask.slash => return Ok(Found::Missing),
            Walk::Found(Resolved::File(entry), _) => entry,
            Walk::Missing | Walk::Escapes => return Ok(Found::Missing),
        };
        file(
            a,
            &shared,
            entry,
            base.immutable,
            ask.head,
            &ask.conditions,
            ask.via.slots(a),
            &ask.peer,
        )
    })()?;
    Ok((found, Some(base)))
}

/// `/<root>/<top>/@<tree>/<names>/`, each name encoded as a listing's href.
fn pinned(ask: &Ask, tree: &str) -> String {
    let Directory::Publish { root, top } = &ask.dir else {
        unreachable!("a distribution path names a publication directory");
    };
    let target = Target::Path {
        root: root.clone(),
        top: top.clone(),
        snapshot: Some(tree.to_string()),
        names: ask.names.clone(),
        slash: true,
    };
    format!("{}{}", ask.via.base(), directory_path(&target))
}

/// When a tree superseded at `superseded` stops being served, and how long it has left.
fn expiry(map: &mut serde_json::Map<String, serde_json::Value>, superseded: u64, now: u64) {
    let expires = superseded.saturating_add(objects::HISTORY_WINDOW.as_secs());
    map.insert("superseded".into(), superseded.into());
    map.insert("expires".into(), expires.into());
    map.insert("remaining".into(), expires.saturating_sub(now).into());
}

/// What a directory's JSON listing and its information say of where it was read.
fn dir_head(ask: &Ask, base: &Base, now: u64) -> serde_json::Map<String, serde_json::Value> {
    let Directory::Publish { root, top } = &ask.dir else {
        unreachable!("a distribution path names a publication directory");
    };
    let mut head = serde_json::Map::new();
    head.insert("root".into(), root.clone().into());
    head.insert("top".into(), top.clone().into());
    head.insert("path".into(), ask.names.join("/").into());
    head.insert("tree".into(), base.tree.digest.clone().into());
    head.insert("current".into(), base.current.into());
    head.insert("pinned".into(), pinned(ask, &base.tree.digest).into());
    if let Some(at) = base.superseded {
        expiry(&mut head, at, now);
    }
    head
}

/// The `published` member of a directory's information: the tree a ref's publication made
/// current, and who published it.
fn publication(ask: &Ask, f: &snapshot::Found, now: u64) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    out.insert("tree".into(), f.tree.digest.clone().into());
    out.insert("current".into(), f.superseded.is_none().into());
    out.insert("pinned".into(), pinned(ask, &f.tree.digest).into());
    if let Some(at) = f.superseded {
        expiry(&mut out, at, now);
    }
    if let Some(p) = &f.published {
        out.insert("gitlab".into(), p.gitlab.clone().into());
        out.insert("project_id".into(), p.project_id.into());
        out.insert("ref".into(), p.git_ref.clone().into());
        if let Some(sha) = &p.sha {
            out.insert("sha".into(), sha.clone().into());
        }
        out.insert("pipeline".into(), p.pipeline.into());
        out.insert("job_id".into(), p.job_id.into());
        out.insert("at".into(), p.at.into());
    }
    serde_json::Value::Object(out)
}

/// Follow links in the parent path, then look up the final entry itself.
/// Read file and link provenance even when the parent listing omits it.
/// An unreadable set gives `null`.
fn entry_info(a: &Arc<Artifacts>, base: &objects::ObjectRef, names: &[String]) -> Result<Found> {
    let (last, parent) = names.split_last().expect("a name below the top");
    let (tree, resolved) = match a.walk(base, &parent.join("/"))? {
        Walk::Found(Resolved::Dir(tree), resolved) => (tree, resolved),
        _ => return Ok(Found::Missing),
    };
    let Some(entry) = a.lookup(&tree, last)? else {
        return Ok(Found::Missing);
    };
    let rev = a.revocations()?;
    let mut row = listing::row_of(a, base, parent, &entry, &rev)?;
    // A directory has no set, and shows none.
    if let Some(set) = &row.set {
        row.provenance = Some(match listing::provenance_of(a, set) {
            Some(p) => {
                let path: Vec<&str> = resolved
                    .iter()
                    .map(String::as_str)
                    .chain([last.as_str()])
                    .collect();
                listing::projection(&p, &path.join("/"))
            }
            None => serde_json::Value::Null,
        });
    }
    Ok(Found::Entry(Box::new(row)))
}

/// The top directories of `root` with a record, each read on its own: no one snapshot.
fn tops(a: &Arc<Artifacts>, root: &str, rep: listing::Rep, limits: &Limits) -> Result<Found> {
    let budget = listing::Budget::new(limits.resolve);
    let _shared = a.store.lock_shared()?;
    let names = match listing::tops_of(a, root, &limits.listing, &budget)? {
        Ok(names) => names,
        Err(r) => return Ok(Found::Refused(r)),
    };
    let mut rows = Vec::new();
    for top in names {
        if budget.spent() {
            return Ok(Found::Refused(listing::Refused::OutOfTime));
        }
        let dir = Directory::Publish {
            root: root.to_string(),
            top: top.clone(),
        };
        if dir.repository().is_err() {
            continue;
        }
        if let Some((_, record)) = a.current(&dir)? {
            rows.push(listing::Row {
                name: top,
                target: None,
                shown: listing::Shown::Dir {
                    size: record.totals.size,
                    entries: record.totals.entries,
                    mtime: None,
                },
                tree: Some(record.current.digest),
                set: None,
                provenance: None,
            });
        }
    }
    let mut head = serde_json::Map::new();
    head.insert("root".into(), root.into());
    Ok(Found::Listing {
        head,
        rows,
        partial: false,
        rep,
    })
}

/// `roots` as a listing of directories, by name only: an index reads nothing of the store,
/// so no one root's size or its record's state makes it slow or refuses it.
fn index(roots: Vec<String>, rep: listing::Rep) -> Found {
    let rows = roots
        .into_iter()
        .map(|name| listing::Row {
            name,
            target: None,
            shown: listing::Shown::Dir {
                size: 0,
                entries: 0,
                mtime: None,
            },
            tree: None,
            set: None,
            provenance: None,
        })
        .collect();
    Found::Listing {
        head: serde_json::Map::new(),
        rows,
        partial: false,
        rep,
    }
}

/// What a request with `conditions` gets of the file `entry`, under a URL whose bytes never change
/// when `immutable`. For a GET that sends bytes, the body first takes its weight of `slots` for
/// `peer`, then what it reads is leased. The body holds `peer`'s watch, if there is one.
///
/// If a chunk that the request needs is not stored, the file is rebuilt from its fold. Such a
/// rebuild takes as many slots as reading the whole file.
#[allow(clippy::too_many_arguments)]
fn file(
    a: &Arc<Artifacts>,
    shared: &crate::LockGuard,
    entry: Box<Entry>,
    immutable: bool,
    head: bool,
    conditions: &Conditions,
    slots: &Arc<BodySlots>,
    peer: &Peer,
) -> Result<Found> {
    let Some((info, chunks)) = a.readable_file(&entry.object)? else {
        return Ok(Found::Gone);
    };
    let outcome = file::evaluate(
        head,
        conditions,
        &Validators {
            etag: format!("\"{}\"", info.sha256),
            mtime: Some(entry.mtime),
            len: info.size,
            immutable,
        },
    );
    let (start, len) = match outcome {
        _ if head => {
            return Ok(Found::File {
                entry,
                info,
                outcome,
                body: None,
            });
        }
        Outcome::Full => (0, info.size),
        Outcome::Partial { start, len } => (start, len),
        _ => {
            return Ok(Found::File {
                entry,
                info,
                outcome,
                body: None,
            });
        }
    };
    let wanted = Wanted {
        object: &entry.object,
        info: &info,
        chunks,
        start,
        len,
    };
    let by = Asker {
        client: peer.client.map(|Client(ip)| ip),
        job: false,
    };
    let opened = body::open(a, shared, wanted, by, &|chunks| {
        let permit = slots.take(peer.client, 1 + chunks / BODY_WEIGHT_CHUNKS)?;
        Some(Arc::new(permit))
    })?;
    Ok(match opened {
        Opened::Ready(reader) => Found::File {
            entry,
            info,
            outcome,
            body: Some(Box::new(reader.holding(peer.watched()))),
        },
        Opened::Waiting(waiting) => Found::Waiting {
            entry,
            info,
            outcome,
            waiting,
        },
        Opened::Refused(why) => not_rebuilt(why)?,
    })
}

impl Artifacts {
    /// Hold `n` of the distribution surfaces' body slots, as downloads to `client` (an IPv4
    /// address) would, or to no client address in particular.
    #[doc(hidden)]
    pub fn hold_body_slots(&self, n: usize, client: Option<IpAddr>) -> Option<BodyPermit> {
        match client {
            Some(ip) => self.body_slots.take(Some(Client(ip)), n),
            None => {
                let permit = Arc::clone(&self.body_slots.all)
                    .try_acquire_many_owned(n as u32)
                    .ok()?;
                Some(BodyPermit {
                    _permit: permit,
                    client: None,
                })
            }
        }
    }
}

impl Artifacts {
    /// The body slots free on the registry's own listener.
    #[doc(hidden)]
    pub fn registry_body_slots_free(&self) -> usize {
        self.registry_body_slots.all.available_permits()
    }
}

/// The client address a request came from, as its connections are counted: an IPv4
/// address, or an IPv6 /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Client(pub IpAddr);

/// The client's address and optional connection watch. On the registry listener,
/// a file body holds the watch for as long as it holds body slots or a rebuilt copy.
#[derive(Clone, Default)]
pub(super) struct Peer {
    pub(super) client: Option<Client>,
    watch: Option<stall::Watch>,
}

impl Peer {
    pub(super) fn of<B>(req: &Request<B>) -> Self {
        Peer {
            client: req.extensions().get::<Client>().copied(),
            watch: req.extensions().get::<stall::Watch>().cloned(),
        }
    }

    /// Hold the connection's reader to its minimum pace for as long as the returned value is held.
    pub(super) fn watched(&self) -> Option<stall::Watched> {
        self.watch.as_ref().map(stall::Watch::hold)
    }
}

/// Weighted slots of the file bodies being sent, a client address holding at most
/// [`BODY_SLOTS_PER_CLIENT_SHARE`]'s share of them.
pub struct BodySlots {
    all: Arc<tokio::sync::Semaphore>,
    per_client: usize,
    clients: Mutex<std::collections::HashMap<IpAddr, usize>>,
}

impl BodySlots {
    pub fn new(size: usize) -> Arc<BodySlots> {
        Arc::new(BodySlots {
            all: Arc::new(tokio::sync::Semaphore::new(size)),
            per_client: (size / BODY_SLOTS_PER_CLIENT_SHARE).max(1),
            clients: Mutex::default(),
        })
    }

    /// `weight` slots for a body sent to `client`, a client's share at most, or `None` when
    /// they are not all free, or the client would hold more than its share.
    fn take(self: &Arc<Self>, client: Option<Client>, weight: usize) -> Option<BodyPermit> {
        let weight = weight.clamp(1, self.per_client);
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(Client(ip)) = client
            && clients.get(&ip).copied().unwrap_or(0) + weight > self.per_client
        {
            return None;
        }
        let permit = Arc::clone(&self.all)
            .try_acquire_many_owned(weight as u32)
            .ok()?;
        if let Some(Client(ip)) = client {
            *clients.entry(ip).or_insert(0) += weight;
        }
        Some(BodyPermit {
            _permit: permit,
            client: client.map(|Client(ip)| (Arc::clone(self), ip, weight)),
        })
    }
}

/// Body slots held, given back on drop.
pub struct BodyPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    client: Option<(Arc<BodySlots>, IpAddr, usize)>,
}

impl Drop for BodyPermit {
    fn drop(&mut self) {
        if let Some((slots, ip, weight)) = self.client.take() {
            let mut clients = slots.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(held) = clients.get_mut(&ip) {
                *held = held.saturating_sub(weight);
                if *held == 0 {
                    clients.remove(&ip);
                }
            }
        }
    }
}

/// The request's path as a page shows it: its names, HTML-escaped, without a trailing
/// slash; a capability's handle left out.
fn shown_path(target: &Target) -> String {
    let names: Vec<String> = match target {
        Target::Icon | Target::Index { .. } => Vec::new(),
        Target::Root { root, .. } => vec![root.clone()],
        Target::Path {
            root,
            top,
            snapshot,
            names,
            ..
        } => [root.clone(), top.clone()]
            .into_iter()
            .chain(snapshot.iter().map(|s| format!("@{s}")))
            .chain(names.iter().cloned())
            .collect(),
        Target::Capability { names, .. } => ["c".to_string(), "…".to_string()]
            .into_iter()
            .chain(names.iter().cloned())
            .collect(),
    };
    format!("/{}", crate::html_escape(&names.join("/")))
}

/// What rendering a listing takes from the request: the path a page shows, whether rows show
/// their provenance, and the most bytes a listing renders to.
struct Render {
    shown: String,
    /// An index's rows are names only: its JSON carries no sizes.
    index: bool,
    base: &'static str,
    provenance: bool,
    cap: usize,
}

impl Render {
    fn of(target: &Target, limits: &Limits, alias: Option<&Alias>, via: Via) -> Render {
        let shown = shown_path(target);
        let shown = match alias {
            Some(a) => a.as_sent(shown, crate::html_escape),
            None => shown,
        };
        Render {
            shown: format!("{}{shown}", via.base()),
            base: via.base(),
            index: matches!(target, Target::Index { .. }),
            provenance: matches!(target, Target::Path { .. }),
            cap: limits.listing.rendered,
        }
    }

    /// `found`, a listing, a directory's description or an entry's row rendered in memory
    /// and hashed; anything else as it is.
    fn apply(&self, found: Found) -> Result<Found> {
        let (body, content_type, html) = match found {
            Found::DirInfo(info) => (serde_json::to_vec(&info)?, DIR_INFO, false),
            Found::Entry(row) => (
                serde_json::to_vec(&listing::row_json(&row, true))?,
                "application/json",
                false,
            ),
            Found::Listing {
                head: members,
                rows,
                partial,
                rep,
            } => {
                let rendered = match rep {
                    listing::Rep::Json | listing::Rep::DirInfo => {
                        let mut head = members;
                        if partial {
                            head.insert("provenance_partial".into(), true.into());
                        }
                        let listed = if self.index {
                            listing::json_names(head, &rows, self.cap)
                        } else {
                            listing::json_listing(head, &rows, self.provenance, self.cap)
                        };
                        listed.map(|b| (b, "application/json", false))
                    }
                    listing::Rep::Html => {
                        listing::html_listing(&self.shown, self.base, &rows, self.cap)
                            .map(|b| (b, "text/html; charset=utf-8", true))
                    }
                };
                match rendered {
                    Some(rendered) => rendered,
                    None => return Ok(Found::Refused(listing::Refused::TooLarge)),
                }
            }
            found => return Ok(found),
        };
        Ok(Found::Memory {
            etag: format!("\"{}\"", crate::sha256_hex_raw(&body)),
            body: Bytes::from(body),
            content_type,
            html,
        })
    }
}

/// Serve the rendered body with its SHA-256 as the `ETag`. Apply file range and
/// conditional request rules.
fn in_memory(
    body: Bytes,
    etag: String,
    content_type: &'static str,
    html: bool,
    answer: &Answer,
) -> Result<Response<Body>> {
    let len = body.len() as u64;
    let outcome = file::evaluate(
        answer.head,
        answer.conditions,
        &Validators {
            etag: etag.clone(),
            mtime: None,
            len,
            immutable: false,
        },
    );
    let mut b = Response::builder()
        .status(status_of(outcome))
        .header(ETAG, etag)
        .header(ACCEPT_RANGES, "bytes");
    if matches!(outcome, Outcome::Full | Outcome::Partial { .. }) {
        b = b.header(CONTENT_TYPE, content_type);
        if html {
            b = b
                .header(
                    "content-security-policy",
                    "default-src 'none'; img-src 'self'",
                )
                .header(hyper::header::REFERRER_POLICY, "no-referrer");
        }
    }
    let body = match outcome {
        Outcome::Full => {
            b = b.header(CONTENT_LENGTH, len);
            body
        }
        Outcome::Partial { start, len: n } => {
            b = b.header(CONTENT_LENGTH, n).header(
                CONTENT_RANGE,
                format!("bytes {start}-{}/{len}", start + n - 1),
            );
            body.slice(start as usize..(start + n) as usize)
        }
        Outcome::Unsatisfiable => {
            b = b
                .header(CONTENT_RANGE, format!("bytes */{len}"))
                .header(CONTENT_LENGTH, 0);
            Bytes::new()
        }
        Outcome::PreconditionFailed => {
            b = b.header(CONTENT_LENGTH, 0);
            Bytes::new()
        }
        Outcome::NotModified => Bytes::new(),
    };
    Ok(b.body(body_of(if answer.head { Bytes::new() } else { body }))?)
}

fn status_of(outcome: Outcome) -> StatusCode {
    match outcome {
        Outcome::Full => StatusCode::OK,
        Outcome::Partial { .. } => StatusCode::PARTIAL_CONTENT,
        Outcome::NotModified => StatusCode::NOT_MODIFIED,
        Outcome::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
        Outcome::Unsatisfiable => StatusCode::RANGE_NOT_SATISFIABLE,
    }
}

/// The answer to `found`, which [`Found::whole`] has already waited for. `found` was read in
/// `base`. The answer names the tree of `base` on the statuses that answer from that tree.
fn respond(found: Found, base: Option<&Base>, answer: &Answer) -> Result<Response<Body>> {
    let mut resp = respond_found(found, answer)?;
    if let Some(base) = base
        && matches!(
            resp.status().as_u16(),
            200 | 206 | 301 | 304 | 410 | 412 | 416
        )
    {
        resp.headers_mut().insert(
            TREE_HEADER,
            hyper::header::HeaderValue::from_str(&base.tree.digest)?,
        );
    }
    Ok(resp)
}

fn respond_found(found: Found, answer: &Answer) -> Result<Response<Body>> {
    let target = answer.target;
    let head = answer.head;
    Ok(match found {
        Found::Missing => not_found(),
        Found::Waiting { .. } => anyhow::bail!("a file still being rebuilt was about to be sent"),
        Found::Busy => unavailable("too many downloads at once: try again"),
        Found::NotRebuilt(seconds, why) => unavailable_for(seconds, why),
        Found::Gone => error_response(StatusCode::GONE, "REVOKED", "this file is revoked"),
        Found::Redirect => redirect(target, answer.query, answer.alias, answer.via)?,
        Found::Refused(listing::Refused::TooLarge) => too_large(target),
        Found::Refused(listing::Refused::OutOfTime) => {
            unavailable("this directory takes too long to list now: try again")
        }
        Found::BadQuery(why) => error_response(StatusCode::BAD_REQUEST, "UNSUPPORTED", why),
        Found::Memory {
            body,
            etag,
            content_type,
            html,
        } => in_memory(body, etag, content_type, html, answer)?,
        // Rendered here only if resolution did not.
        found @ (Found::DirInfo(_) | Found::Listing { .. } | Found::Entry(_)) => respond_found(
            Render::of(target, answer.limits, answer.alias, answer.via).apply(found)?,
            answer,
        )?,
        Found::File {
            entry,
            info,
            outcome,
            body,
        } => {
            let etag = format!("\"{}\"", info.sha256);
            let mut b = Response::builder()
                .status(status_of(outcome))
                .header(ETAG, &etag);
            match outcome {
                Outcome::Full | Outcome::Partial { .. } => {
                    b = b
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .header(CONTENT_DISPOSITION, "attachment")
                        .header(ACCEPT_RANGES, "bytes")
                        .header(LAST_MODIFIED, crate::objects::http_date_secs(entry.mtime))
                        .header("x-vk-sha256", &info.sha256);
                }
                Outcome::Unsatisfiable => {
                    b = b.header(CONTENT_RANGE, format!("bytes */{}", info.size));
                }
                Outcome::NotModified | Outcome::PreconditionFailed => {}
            }
            match outcome {
                Outcome::Full => b = b.header(CONTENT_LENGTH, info.size),
                Outcome::Partial { start, len } => {
                    b = b.header(CONTENT_LENGTH, len).header(
                        CONTENT_RANGE,
                        format!("bytes {start}-{}/{}", start + len - 1, info.size),
                    );
                }
                Outcome::NotModified => {}
                Outcome::PreconditionFailed | Outcome::Unsatisfiable => {
                    b = b.header(CONTENT_LENGTH, 0);
                }
            }
            match body {
                Some(reader) if !head => {
                    b.body(crate::stream_body(reader, "a distributed file"))?
                }
                _ => b.body(body_of(Bytes::new()))?,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::ArtifactsSpec;
    use crate::artifacts::capabilities::tests::a_handle;
    use crate::artifacts::policy::PublishRoot;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn path(root: &str, top: &str, snapshot: Option<&str>, names: &[&str], slash: bool) -> Target {
        Target::Path {
            root: root.into(),
            top: top.into(),
            snapshot: snapshot.map(str::to_string),
            names: names.iter().map(|n| n.to_string()).collect(),
            slash,
        }
    }

    /// Rewriting preserves the raw suffix and parses like a direct request.
    /// Redirects and HTML titles restore the alias from the decoded names.
    #[test]
    fn an_alias_is_its_target_under_another_name() {
        let alias = |from: &str, root: &str, top: Option<&str>| Alias {
            from: from.into(),
            root: root.into(),
            top: top.map(str::to_string),
        };
        let aliases = [
            alias("java", "tools", Some("java")),
            alias("packages", "upload", None),
        ];
        let hex = "a".repeat(64);
        for (raw, direct) in [
            ("/java/a.tar.gz", "/tools/java/a.tar.gz".to_string()),
            ("//java//sub/", "/tools/java//sub/".to_string()),
            ("/java", "/tools/java".to_string()),
            ("/%6Aava/x", "/tools/java/x".to_string()),
            ("/packages/pool/x.deb", "/upload/pool/x.deb".to_string()),
            ("/packages", "/upload".to_string()),
            (
                &format!("/java/@sha256:{hex}/x"),
                format!("/tools/java/@sha256:{hex}/x"),
            ),
        ] {
            let (rewritten, _) = aliased(&aliases, raw).unwrap();
            assert_eq!(rewritten, direct, "{raw}");
            assert_eq!(parse(&rewritten), parse(&direct));
        }
        assert!(matches!(
            parse(
                &aliased(&aliases, &format!("/java/@sha256:{hex}/x"))
                    .unwrap()
                    .0
            ),
            Ok(Target::Path {
                snapshot: Some(_),
                ..
            })
        ));
        for raw in ["/tools/java/x", "/javas/x", "/c/x", "/", "", "/%zz/x"] {
            assert!(aliased(&aliases, raw).is_none(), "{raw}");
        }
        // Where a redirect and a page send the client: the alias, encoded from names.
        let java = &aliases[0];
        let sub = path("tools", "java", None, &["sub dir"], false);
        assert_eq!(
            java.as_sent(directory_path(&sub), href_name),
            "/java/sub%20dir/"
        );
        assert_eq!(
            java.as_sent(shown_path(&sub), crate::html_escape),
            "/java/sub dir"
        );
        let top = path("tools", "java", None, &[], false);
        assert_eq!(java.as_sent(directory_path(&top), href_name), "/java/");
        let root = Target::Root {
            root: "upload".into(),
            slash: false,
        };
        assert_eq!(
            aliases[1].as_sent(directory_path(&root), href_name),
            "/packages/"
        );
        let other = path("upload", "pool", None, &[], false);
        assert_eq!(
            aliases[1].as_sent(directory_path(&other), href_name),
            "/packages/pool/"
        );
        // `java` must not match `javascript`.
        let near = path("tools", "javascript", None, &[], false);
        assert_eq!(
            java.as_sent(directory_path(&near), href_name),
            "/tools/javascript/"
        );
    }

    #[test]
    fn a_path_is_names_or_refused() {
        use StatusCode as S;
        let h = a_handle();
        let cap = |names: &[&str], slash| {
            Ok(Target::Capability {
                handle: h.clone(),
                names: names.iter().map(|n| n.to_string()).collect(),
                slash,
            })
        };
        let long = "a".repeat(256);
        // As long as a path may be, then a byte more.
        let max = format!("/r/t{}", "/a".repeat((MAX_PATH - 4) / 2));
        assert_eq!(max.len(), MAX_PATH);
        for (raw, want) in [
            ("/".to_string(), Ok(Target::Index { slash: true })),
            ("//".to_string(), Ok(Target::Index { slash: true })),
            (String::new(), Ok(Target::Index { slash: false })),
            (
                "/r".into(),
                Ok(Target::Root {
                    root: "r".into(),
                    slash: false,
                }),
            ),
            (
                "/r/".into(),
                Ok(Target::Root {
                    root: "r".into(),
                    slash: true,
                }),
            ),
            ("/r/t".into(), Ok(path("r", "t", None, &[], false))),
            (
                "/r/t/a%20b".into(),
                Ok(path("r", "t", None, &["a b"], false)),
            ),
            ("/r/t/a+b".into(), Ok(path("r", "t", None, &["a+b"], false))),
            ("/r/t/../x".into(), Err(S::BAD_REQUEST)),
            ("/r/t/./x".into(), Err(S::BAD_REQUEST)),
            ("/r/t/%2e%2e/x".into(), Err(S::BAD_REQUEST)),
            ("/r/t/a%2Fb".into(), Err(S::BAD_REQUEST)),
            ("/r/t//x".into(), Ok(path("r", "t", None, &["x"], false))),
            ("//r/t/x".into(), Ok(path("r", "t", None, &["x"], false))),
            ("/r/t/d/".into(), Ok(path("r", "t", None, &["d"], true))),
            ("/r/t/a%00b".into(), Err(S::BAD_REQUEST)),
            ("/r/t/%zz".into(), Err(S::BAD_REQUEST)),
            ("/r/t/%ff".into(), Err(S::BAD_REQUEST)),
            (format!("/r/t/{long}"), Err(S::BAD_REQUEST)),
            (format!("{max}a"), Err(S::URI_TOO_LONG)),
            (
                format!("/r/t/@sha256:{HEX}/x"),
                Ok(path(
                    "r",
                    "t",
                    Some(&format!("sha256:{HEX}")),
                    &["x"],
                    false,
                )),
            ),
            (
                format!("/r/t/%40sha256%3A{HEX}/x"),
                Ok(path(
                    "r",
                    "t",
                    None,
                    &[&format!("@sha256:{HEX}"), "x"],
                    false,
                )),
            ),
            (
                format!("/r/t/@sha256:{}/x", &HEX[1..]),
                Ok(path(
                    "r",
                    "t",
                    None,
                    &[&format!("@sha256:{}", &HEX[1..]), "x"],
                    false,
                )),
            ),
            (
                format!("/r/t/@SHA256:{HEX}/x"),
                Ok(path(
                    "r",
                    "t",
                    None,
                    &[&format!("@SHA256:{HEX}"), "x"],
                    false,
                )),
            ),
            (format!("/c/{h}/x"), cap(&["x"], false)),
            (format!("/c/{h}//x"), cap(&["x"], false)),
            (format!("/c/{h}/d/"), cap(&["d"], true)),
            (format!("/c//{h}/x"), Err(S::NOT_FOUND)),
            ("/c/nothandle/x".into(), Err(S::NOT_FOUND)),
            ("/c".into(), Err(S::NOT_FOUND)),
            (format!("/%63/{h}/x"), Err(S::NOT_FOUND)),
            (format!("//c/{h}/x"), Err(S::NOT_FOUND)),
            ("/icons/folder.gif".into(), Ok(Target::Icon)),
            ("/icons/unknown.gif".into(), Ok(Target::Icon)),
            ("/icons/other.gif".into(), Err(S::NOT_FOUND)),
            ("/icons/folder.gif/".into(), Err(S::NOT_FOUND)),
            ("/R/t".into(), Err(S::NOT_FOUND)),
            (
                "/r/t/a..b".into(),
                Ok(path("r", "t", None, &["a..b"], false)),
            ),
            ("r/t".into(), Err(S::BAD_REQUEST)),
        ] {
            assert_eq!(parse(&raw), want, "{raw}");
        }
        assert!(parse(&max).is_ok());
        // what a log keeps of a path routing would not take a handle from holds none
        assert!(!capabilities::logged(&format!("/c//{h}/x")).contains(&h));
    }

    /// A redirect's `Location` is the target's own canonical path: it parses back to the
    /// same directory, and is never a path to another host.
    /// Every URL the listener emits for the deepest tree of the longest names, each byte of
    /// them encoded, fits [`MAX_PATH`] and reads back as what it names: a directory's pin and
    /// redirect, a child's href joined to it; and a path through links, deeper than any tree
    /// stores, is accepted while it fits.
    #[test]
    fn every_emitted_url_is_accepted() {
        // 255 bytes, each percent-encoded
        let longest = "é".repeat(objects::MAX_NAME / 2) + "%";
        assert_eq!(longest.len(), objects::MAX_NAME);
        let names = vec![longest.clone(); objects::MAX_DEPTH as usize - 1];
        let dir = Target::Path {
            root: "r".into(),
            top: "t".into(),
            snapshot: Some(format!("sha256:{HEX}")),
            names: names.clone(),
            slash: true,
        };
        let pinned = directory_path(&dir);
        assert!(pinned.len() <= MAX_PATH, "{}", pinned.len());
        assert_eq!(parse(&pinned).unwrap(), dir);
        let child = format!("{pinned}{}", href_name(&longest));
        assert!(child.len() <= MAX_PATH, "{}", child.len());
        let mut deeper = names;
        deeper.push(longest.clone());
        let Target::Path {
            root,
            top,
            snapshot,
            ..
        } = dir.clone()
        else {
            unreachable!()
        };
        let want = Target::Path {
            root,
            top,
            snapshot,
            names: deeper,
            slash: false,
        };
        assert_eq!(parse(&child).unwrap(), want);
        // a redirect to the child, were it a directory, names it with its slash
        let location = directory_path(&parse(&child).unwrap());
        assert_eq!(location, format!("{child}/"));
        // through links a path can be deeper than a tree: accepted while it fits
        let deep = format!("/r/t/{}", "a/".repeat((MAX_PATH - 6) / 2));
        assert!(deep.len() <= MAX_PATH);
        assert!(matches!(parse(&deep), Ok(Target::Path { names, .. }) if names.len() > 10_000));
        let over = format!("{deep}{}", "a".repeat(MAX_PATH + 1 - deep.len()));
        assert_eq!(parse(&over), Err(StatusCode::URI_TOO_LONG));
    }

    #[test]
    fn a_redirect_is_the_canonical_path() {
        for raw in [
            "/r/t/a%20b/@x".to_string(),
            "/r/t//x".into(),
            "//evil.example/t/x".into(),
            format!("/r/t/@sha256:{HEX}/d"),
            format!("/r/t/%40sha256%3A{HEX}"),
            "/r".into(),
            format!("/c/{}/d", a_handle()),
        ] {
            let target = parse(&raw).unwrap();
            let location = directory_path(&target);
            assert!(
                location.starts_with('/') && !location.starts_with("//"),
                "{location}"
            );
            let back = parse(&location).unwrap();
            let unslashed = |t: Target| match t {
                Target::Root { root, .. } => Target::Root { root, slash: true },
                Target::Path {
                    root,
                    top,
                    snapshot,
                    names,
                    ..
                } => Target::Path {
                    root,
                    top,
                    snapshot,
                    names,
                    slash: true,
                },
                Target::Capability { handle, names, .. } => Target::Capability {
                    handle,
                    names,
                    slash: true,
                },
                t => t,
            };
            assert_eq!(back, unslashed(target), "{raw} -> {location}");
        }
        assert_eq!(href_name("a b&c+d~é"), "a%20b%26c+d~%C3%A9");
    }

    #[test]
    fn a_host_is_read_strictly() {
        let req = |uri: &str, version: Version, hosts: &[&str]| {
            let mut b = Request::builder().uri(uri).version(version);
            for h in hosts {
                b = b.header(hyper::header::HOST, *h);
            }
            request_host(&b.body(()).unwrap())
        };
        let v11 = Version::HTTP_11;
        assert_eq!(
            req("/r/", v11, &["Repo.Example:8443"]),
            Ok(Some("repo.example".into()))
        );
        assert_eq!(
            req("/r/", v11, &["repo.example."]),
            Ok(Some("repo.example".into()))
        );
        assert_eq!(req("/r/", v11, &["[0:0::1]:80"]), Ok(Some("::1".into())));
        assert_eq!(req("/r/", v11, &["10.0.0.1"]), Ok(Some("10.0.0.1".into())));
        // an absolute-form target's authority outranks the header
        assert_eq!(
            req("http://abs.example/r/", v11, &["other.example"]),
            Ok(Some("abs.example".into()))
        );
        assert_eq!(req("/r/", Version::HTTP_10, &[]), Ok(None));
        for bad in [
            &["a.example", "b.example"][..],
            &[],
            &["a b"],
            &["a.example:x"],
            &["[::1"],
            &["user@a.example"],
            &["a_b.example"],
            &[""],
        ] {
            assert_eq!(req("/r/", v11, bad), Err(BadHost), "{bad:?}");
        }
    }

    /// A store with an anonymous root served on plain HTTP too (`pub`), an anonymous one
    /// (`anon`) and a key root (`priv`), and a keys file: one key for `priv`, one for `anon`,
    /// one for every root.
    fn store(tag: &str, hosts: Vec<HostSpec>) -> (Arc<Artifacts>, [String; 3]) {
        let dir = crate::testtmp::root().join(format!("dist-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::Store::new(dir.join("image")).unwrap();
        let new = |scope: Option<&[String]>| keys::new_key("k", scope).unwrap();
        let (own, own_line) = new(Some(&["priv".to_string()]));
        let (other, other_line) = new(Some(&["anon".to_string()]));
        let (all, all_line) = new(None);
        let keys = dir.join("keys");
        std::fs::write(&keys, format!("{own_line}\n{other_line}\n{all_line}\n")).unwrap();
        let root = |name: &str, access, http| PublishRoot {
            name: name.into(),
            access,
            http,
            ..Default::default()
        };
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 30,
            publish: vec![
                root("pub", Access::Anonymous, true),
                root("anon", Access::Anonymous, false),
                root("priv", Access::Key, false),
            ],
            dist: Some(DistSpec {
                http_addr: Some("127.0.0.1:0".parse().unwrap()),
                hosts,
                keys: Some(keys),
                ..Default::default()
            }),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        (Arc::new(a), [own, other, all])
    }

    /// Admission depends on the transport, the host, the root and the key, and on nothing
    /// else: the whole product, each case's status as expected.
    #[test]
    fn admission_depends_on_surface_host_root_and_key_only() {
        let known = |roots: &[&str]| HostSpec {
            name: "known.example".into(),
            roots: roots.iter().map(|r| r.to_string()).collect(),
        };
        let base64 = |s: &str| keys::tests::base64(s.as_bytes());
        for (tag, hosts, star) in [
            ("admit-host", vec![known(&["pub", "anon", "priv"])], false),
            (
                "admit-star",
                vec![
                    known(&["pub"]),
                    HostSpec {
                        name: "*".into(),
                        roots: vec!["*".into()],
                    },
                ],
                true,
            ),
        ] {
            let (a, [own, other, all]) = store(tag, hosts);
            let dist = a.dist().unwrap();
            let keys: Vec<(&str, Vec<String>)> = vec![
                ("none", vec![]),
                (
                    "unknown",
                    vec![format!("Bearer {KEY}", KEY = format!("vkp_{HEX}"))],
                ),
                ("other", vec![format!("Bearer {other}")]),
                ("own", vec![format!("Bearer {own}")]),
                (
                    "own-basic",
                    vec![format!("Basic {}", base64(&format!("u:{own}")))],
                ),
                ("all", vec![format!("Bearer {all}")]),
                ("maintenance", vec![format!("Bearer vkm_{HEX}")]),
                (
                    "two",
                    vec![format!("Bearer {own}"), format!("Bearer {own}")],
                ),
            ];
            for secure in [false, true] {
                for host in [Some("known.example"), Some("other.example"), None] {
                    for root in ["pub", "anon", "priv"] {
                        for (key, values) in &keys {
                            let mut headers = hyper::HeaderMap::new();
                            for v in values {
                                headers.append(hyper::header::AUTHORIZATION, v.parse().unwrap());
                            }
                            for target in [
                                path(root, "t", None, &["f"], false),
                                Target::Root {
                                    root: root.into(),
                                    slash: true,
                                },
                            ] {
                                let got = match admit(&a, dist, secure, host, &target, &headers) {
                                    Ok(_) => 200,
                                    Err(r) => r.status().as_u16(),
                                };
                                let visible = star || host == Some("known.example");
                                let want = if !visible {
                                    404
                                } else if !secure {
                                    if root == "pub" { 200 } else { 404 }
                                } else if root != "priv" {
                                    200
                                } else {
                                    match *key {
                                        "own" | "own-basic" | "all" => 200,
                                        "other" => 403,
                                        _ => 401,
                                    }
                                };
                                assert_eq!(
                                    got, want,
                                    "{tag} secure={secure} host={host:?} root={root} key={key} {target:?}"
                                );
                            }
                        }
                    }
                }
            }
            // icons on either transport and any host; capabilities over HTTPS only
            let none = hyper::HeaderMap::new();
            for secure in [false, true] {
                assert!(admit(&a, dist, secure, None, &Target::Icon, &none).is_ok());
                let cap = Target::Capability {
                    handle: a_handle(),
                    names: vec![],
                    slash: false,
                };
                assert_eq!(
                    admit(&a, dist, secure, Some("other.example"), &cap, &none).is_ok(),
                    secure
                );
            }
            // an unconfigured root is not found, whatever is presented
            let unknown = path("nope", "t", None, &[], false);
            let err = admit(&a, dist, true, Some("known.example"), &unknown, &none).unwrap_err();
            assert_eq!(err.status(), StatusCode::NOT_FOUND);
        }
    }

    /// A client holds at most its share of the body slots, its weight counted; another client
    /// still takes what is free, and a body ended gives its weight back.
    #[test]
    fn a_client_holds_at_most_its_share_of_the_body_slots() {
        let slots = BodySlots::new(16);
        let (one, two) = (
            Some(Client("192.0.2.1".parse().unwrap())),
            Some(Client("192.0.2.2".parse().unwrap())),
        );
        let a = slots.take(one, 3).unwrap();
        assert!(slots.take(one, 2).is_none());
        let b = slots.take(one, 1).unwrap();
        // a body heavier than a share takes a share
        let c = slots.take(two, 100).unwrap();
        assert_eq!(slots.all.available_permits(), 8);
        assert!(slots.take(two, 1).is_none());
        let d = (slots.take(None, 4).unwrap(), slots.take(None, 4).unwrap());
        assert!(
            slots
                .take(Some(Client("192.0.2.3".parse().unwrap())), 1)
                .is_none()
        );
        drop((a, d));
        let _e = slots.take(one, 3).unwrap();
        drop((b, c));
        assert!(
            slots
                .clients
                .lock()
                .unwrap()
                .get(&"192.0.2.2".parse().unwrap())
                .is_none()
        );
        assert_eq!(slots.all.available_permits(), 13);
    }

    /// Every read slot taken, a read waits [`READ_WAIT`] and is turned away; one waiting
    /// and dropped leaves every slot as it was.
    #[tokio::test(start_paused = true)]
    async fn reads_wait_for_a_slot_then_are_turned_away() {
        let (a, _) = store("slots", any_host());
        let held = Arc::clone(&a.read_slots)
            .acquire_many_owned(READ_SLOTS as u32)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        assert!(blocking(&a, |_| Ok(()), Ok).await.unwrap().is_none());
        assert!(started.elapsed() >= READ_WAIT);
        let waiting = {
            let a = Arc::clone(&a);
            tokio::spawn(async move { blocking(&a, |_| Ok(()), Ok).await })
        };
        tokio::time::sleep(READ_WAIT / 2).await;
        waiting.abort();
        let _ = waiting.await;
        drop(held);
        assert_eq!(a.read_slots.available_permits(), READ_SLOTS);
        assert_eq!(blocking(&a, |_| Ok(7), Ok).await.unwrap(), Some(7));
        assert_eq!(a.read_slots.available_permits(), READ_SLOTS);
        // what was resolved is rendered under the read slot, the lock waiter let go
        let (slots, waiters) = (Arc::clone(&a.read_slots), Arc::clone(&a.store.lock_waiters));
        let all_waiters = waiters.available_permits();
        let seen = blocking(
            &a,
            |a| Ok(Arc::clone(&a.store.lock_waiters).available_permits()),
            move |resolving| {
                Ok((
                    resolving,
                    slots.available_permits(),
                    waiters.available_permits(),
                ))
            },
        )
        .await
        .unwrap();
        assert_eq!(seen, Some((all_waiters - 1, READ_SLOTS - 1, all_waiters)));
    }

    /// Every lock waiter of the store taken, a read is turned away after [`READ_WAIT`]
    /// counted from when it started waiting for its read slot, and gives that slot back.
    #[tokio::test(start_paused = true)]
    async fn a_read_waits_no_longer_for_the_store() {
        let (a, _) = store("waiters", any_host());
        let mut waiters = Vec::new();
        for _ in 0..crate::LOCK_WAITERS {
            waiters.push(a.store.lock_waiter().await.unwrap());
        }
        let started = tokio::time::Instant::now();
        assert!(blocking(&a, |_| Ok(()), Ok).await.unwrap().is_none());
        let waited = started.elapsed();
        assert!(waited >= READ_WAIT && waited < READ_WAIT * 2, "{waited:?}");
        assert_eq!(a.read_slots.available_permits(), READ_SLOTS);
        drop(waiters);
        assert_eq!(blocking(&a, |_| Ok(1), Ok).await.unwrap(), Some(1));
    }

    #[test]
    fn a_reader_reads_what_its_credential_reads() {
        let scope = |action, repo_pattern: &str| Scope {
            action,
            repo_pattern: repo_pattern.into(),
        };
        assert!(!Reader::Nobody.reads("publish/product/iso"));
        assert!(Reader::All.reads("publish/product/iso"));
        let key = Reader::Scoped(vec![
            scope(Action::Read, "publish/product/*"),
            scope(Action::Write, "publish/docs/manual"),
        ]);
        // The wildcard covers the root listing and its top directories. Write implies read.
        assert!(key.reads("publish/product"));
        assert!(key.reads("publish/product/iso"));
        assert!(key.reads("publish/docs/manual"));
        // Exclude other roots, the parent listing, siblings and similar prefixes.
        assert!(!key.reads("publish/secret/iso"));
        assert!(!key.reads("publish/docs"));
        assert!(!key.reads("publish/docs/other"));
        assert!(!key.reads("publish/productx/iso"));
    }

    #[test]
    fn a_public_redirect_and_listing_stay_under_public() {
        let target = path("product", "iso", None, &["d"], false);
        let resp = redirect(&target, Some("a=1"), None, Via::Public).unwrap();
        assert_eq!(resp.headers()[LOCATION], "/public/product/iso/d/?a=1");
        let resp = redirect(&target, None, None, Via::Listener).unwrap();
        assert_eq!(resp.headers()[LOCATION], "/product/iso/d/");
        let render = Render::of(&target, &Limits::default(), None, Via::Public);
        assert_eq!(render.shown, "/public/product/iso/d");
        assert_eq!(render.base, PUBLIC);
    }

    #[test]
    fn only_public_paths_are_public() {
        for p in ["/public", "/public/", "/public/product/iso/a.iso"] {
            assert!(is_public_path(p), "{p}");
        }
        for p in ["/publicity", "/", "/browse", "/product/public"] {
            assert!(!is_public_path(p), "{p}");
        }
    }
}
