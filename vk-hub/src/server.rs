//! Shared hub state, a connection-limited accept loop, and the node listener:
//! `POST /v1/enroll`, the `/v1/node` WebSocket, release and tools downloads and the client API
//! ([`crate::client`]). Like `vk-registry`, it uses hyper with TLS when the config supplies a
//! certificate.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use vk_hub_proto::{
    ENROLL_PATH, EnrollRequest, EnrollResponse, ErrorBody, NODE_PATH, PUBLIC_KEY_LEN, RELEASE_PATH,
    SHA256_LEN, SIGNATURE_LEN, TOOLS_PATH, from_hex_lower,
};

use crate::session::PeerKind;
use crate::store::{Db, Enrollment, RegistryEnrollment, RelayEnrollment};
use vk_hub_proto::{gitlab, registry};

/// A response body: whole, or a release binary streamed from its file.
pub(crate) type Body = BoxBody<Bytes, std::io::Error>;

pub(crate) fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Default heartbeat interval, in seconds, advertised to peers at session start.
pub const HEARTBEAT_SECS: u32 = 5;
// The protocol promises a node at least 1.
const _: () = assert!(HEARTBEAT_SECS >= 1);

/// [`HEARTBEAT_SECS`] as a duration.
pub const HEARTBEAT: Duration = Duration::from_secs(HEARTBEAT_SECS as u64);

/// A session whose node has sent nothing for this many heartbeats is dropped, and a node not
/// heard from for this many — a message or a pong — is shown as unreachable.
pub const MISSED_HEARTBEATS: u32 = 3;

/// Accept backlog: tens of nodes reconnecting at once after a hub restart must all fit.
const LISTEN_BACKLOG: u32 = 1024;

/// How long a client has for each step before it has authenticated: the TLS handshake, its
/// request headers, an enrollment body, a form's body. A node or a browser needs milliseconds
/// for any of them; a peer that holds a connection open without finishing one is only holding
/// it.
pub const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// How much longer than any connection's first `3 * PRE_AUTH_TIMEOUT` a release download may
/// hold it: a few hundred megabytes over a slow link. A peer that stops reading holds it no
/// longer than this.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Connections at once that have not yet reached a session — in TLS, in HTTP, in an
/// enrollment. Far above what a fleet of tens of nodes reconnecting together needs, and what
/// bounds the descriptors and memory an unauthenticated peer can hold. One past it is closed
/// at once.
pub(crate) const MAX_PRE_AUTH: usize = 256;

/// Release and tools downloads at once. Each holds a descriptor, a TLS session and its
/// buffers for up to [`DOWNLOAD_TIMEOUT`], and a node with an update under way can sign as
/// many as it likes: this bounds them. A few for each node of a fleet of tens; one past it is
/// answered 503, to be retried.
pub(crate) const MAX_DOWNLOADS: usize = 64;

/// Client API connections over HTTP/1.1 at once, past their key's check. A client holds one
/// per request in flight, most of them long polls: a relay at 2 to 4 two per running job, its
/// view's and its output's. An idle one costs a descriptor, a task, and a TLS session with its
/// buffers. The cap is shared by every key, not counted per key. One
/// past it is answered `unavailable`. A relay's HTTP/2 connection is not counted: it lives as
/// long as the relay's session, one per relay.
pub(crate) const MAX_CLIENT_CONNS: usize = 1024;

/// Client API requests in flight at once, over every connection: a relay's HTTP/2 connection
/// carries up to [`MAX_CLIENT_STREAMS`], which the connections' cap alone would not bound.
/// Shared by every key and relay; one past it is answered `unavailable`.
pub(crate) const MAX_CLIENT_REQUESTS: usize = 4096;

/// Requests at once on a relay's HTTP/2 connection, its session's stream included. A relay
/// long-polls nothing there, so it keeps far fewer in flight. Past it, its next request waits
/// for one to end.
const MAX_CLIENT_STREAMS: u32 = 512;

/// The headers an HTTP/2 request may carry: a client API request's are well within it.
const MAX_H2_HEADER_LIST: u32 = 8 * 1024;

/// A relay's HTTP/2 connection window, raised from hyper's 1 MiB: room for several
/// submissions' bodies (576 KiB at most each), so its session's stream is never starved of
/// window by them.
const H2_CONNECTION_WINDOW: u32 = 4 << 20;

/// How often an idle HTTP/2 connection is pinged.
const H2_PING_INTERVAL: Duration = Duration::from_secs(20);

/// How long a relay has to answer a ping before its HTTP/2 connection is closed as dead.
const H2_PING_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a client API connection over HTTP/1.1 may stay open past its first three
/// [`PRE_AUTH_TIMEOUT`]s. It then finishes the request it is serving — a long poll at most,
/// within [`CLIENT_DRAIN`] — and closes, and the client dials again.
const CLIENT_LIFETIME: Duration = Duration::from_secs(600);

/// How long a client connection asked to close has to finish its requests.
const CLIENT_DRAIN: Duration = Duration::from_secs(120);

/// What every connection shares: the database, the sessions currently open, and the bounds
/// on connections that have not authenticated and on release downloads.
pub struct Hub {
    pub db: Arc<Db>,
    live: Mutex<HashMap<String, Live>>,
    next_session: AtomicU64,
    /// Permits for connections before their WebSocket upgrade ([`MAX_PRE_AUTH`]).
    pub(crate) connections: Arc<Semaphore>,
    /// Permits for sessions still in their handshake, bounded the same way. Unauthenticated
    /// peers hold at most both caps' worth together: 2 × [`MAX_PRE_AUTH`].
    pub(crate) handshakes: Arc<Semaphore>,
    /// Permits for release downloads under way ([`MAX_DOWNLOADS`]).
    pub(crate) downloads: Arc<Semaphore>,
    /// The web UI's origin, which its sign-in links start with; `None` with the UI off.
    pub ui_url: Option<String>,
    /// Whether the web UI signs people in through OIDC, with the roles granted in the
    /// database.
    pub oidc: bool,
    /// The enrollment and connection URL for `vk node join`, when known
    /// ([`crate::config::HubConfig::node_url`]).
    pub node_url: Option<String>,
    /// `[nodes] release_keys`, which each node enrolling is given to pin.
    node_release_keys: Vec<String>,
    /// Where release binaries are kept; `None` for a hub that holds none.
    releases: Option<std::path::PathBuf>,
    /// Held by a release's add or remove, from its file to its row.
    releases_lock: Mutex<()>,
    /// Held while a fleet update is paused, resumed or aborted, and while it asks the hub to
    /// update itself ([`Hub::fleet_control`]).
    fleet_control: Mutex<()>,
    /// Where tools definitions are kept; `None` for a hub that holds none.
    tools: Option<std::path::PathBuf>,
    /// Held by a tools definition's add or remove, from its file to its row.
    tools_lock: Mutex<()>,
    /// Where releases are fetched from, and the latest fetch.
    pub(crate) fetches: crate::fetch::Fetches,
    /// Bumped whenever anything a page shows may have changed, for its live updates.
    changes: watch::Sender<u64>,
    /// Per-node change counters followed by node pages.
    node_changes: Followed,
    /// Bumped for one placed job when its output grows or its record changes: what the job's
    /// page follows.
    job_changes: Followed,
    /// Bumped by [`Hub::touch`] alone, for pages that show nothing of a node's report or
    /// heartbeat.
    touched: watch::Sender<u64>,
    /// Bumped by [`Hub::jobs_changed`] alone, for the job history's pages.
    jobs: watch::Sender<u64>,
    /// Bumped by [`Hub::jobs_changed`] and [`Hub::egress_changed`], for the Egress page.
    egress: watch::Sender<u64>,
    /// Bumped when a web UI session ends.
    sessions: watch::Sender<u64>,
    /// Permits for client API connections past their key's check ([`MAX_CLIENT_CONNS`]).
    pub(crate) client_conns: Arc<Semaphore>,
    /// Permits for client API requests in flight ([`MAX_CLIENT_REQUESTS`]).
    pub(crate) client_requests: Arc<Semaphore>,
    /// The client instances heard from.
    pub(crate) instances: crate::clients::Instances,
    /// Bumped by [`Hub::clients_changed`] alone, for the keys', servers' and relays' pages (not
    /// a server's).
    client_changes: watch::Sender<u64>,
    /// Bumped by [`Hub::clients_changed`] and [`Hub::arbitration_changed`], for a GitLab
    /// server's page.
    server_changes: watch::Sender<u64>,
    /// Reservations and placed jobs.
    pub(crate) dispatch: crate::jobs::Dispatch,
    /// The keys registry tokens are signed with.
    pub(crate) token_keys: Arc<crate::tokens::Keys>,
    /// How long a node may go unheard before its session is dropped and it shows unreachable:
    /// [`MISSED_HEARTBEATS`] heartbeats.
    pub(crate) quiet: Duration,
    /// Peer heartbeat and ping interval. Defaults to [`HEARTBEAT`].
    pub(crate) heartbeat: Duration,
    /// Time to receive each peer handshake message. Defaults to [`crate::session::HANDSHAKE_STEP`].
    pub(crate) handshake_step: Duration,
    /// What lets the hub hand over to a release without refusing a connection.
    pub(crate) handover: crate::update::Handover,
    /// The hub's own update, when it serves as `vk-hub serve`.
    pub(crate) self_update: std::sync::OnceLock<Arc<crate::update::SelfUpdate>>,
    /// The tokens of the runners added on the hub that their relay has not answered yet, by
    /// command ID: held in memory only, until the relay answers or the command expires.
    pub(crate) runner_tokens: crate::relays::RunnerTokens,
    /// The one install medium upload let run at a time ([`crate::media`]).
    pub(crate) media_uploads: Arc<Semaphore>,
    /// The one install medium rename let run at a time ([`crate::media::rename`]).
    pub(crate) media_renames: Semaphore,
    /// Downloadable media and the latest catalog run.
    pub(crate) media_catalog: crate::media_catalog::Catalog,
    /// Each node's last hour of usage.
    pub(crate) usage: crate::usage::Usages,
    /// Each node's usage history, when the hub keeps one.
    pub(crate) history: Option<Arc<crate::history::History>>,
    /// The hub's own host, as its sampler last read it ([`crate::health`]).
    pub(crate) own: crate::health::Own,
    /// When the hub started, in seconds since the epoch: the counters it keeps start then.
    pub(crate) started_at: u64,
    /// The same moment on the monotonic clock, to measure how long the hub has run.
    pub(crate) started: Instant,
}

/// One node's open session.
struct Live {
    session: u64,
    kind: PeerKind,
    last_heard: Instant,
    /// When the relay heartbeat this session last stored was received, on tokio's clock as
    /// tickets' `claimed_at` is.
    heartbeat_received: Option<tokio::time::Instant>,
    ending: Arc<Ending>,
}

/// External notifications to end a session or send changed desired state and commands.
#[derive(Default)]
pub(crate) struct Ending {
    pub(crate) notify: Notify,
    /// Set before `notify` when the node was removed rather than superseded.
    pub(crate) revoked: AtomicBool,
    /// Set before `notify` for an unanswered offer, not a superseded session.
    pub(crate) unanswered: AtomicBool,
    /// Notified when the node's desired state or commands changed.
    pub(crate) kick: Notify,
}

/// A node's session state, as `vk-hub nodes` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Connected,
    /// No session, or one that has gone quiet: the node's state is unknown, not stopped.
    Unreachable,
}

impl Hub {
    /// The hub keeping its state in `db`, with its web UI at `ui_url` if it serves one.
    pub fn new(db: Arc<Db>, ui_url: Option<String>) -> Self {
        // Session IDs start at a random 64-bit epoch, so an ID a relay's heartbeat was stored
        // with names a session of a later start only by a negligible chance. The epoch only
        // needs to differ across restarts, which the clock does too when the random source
        // fails.
        let mut epoch = [0u8; 8];
        let next_session = if vk_peer::fill_random(&mut epoch).is_ok() {
            u64::from_le_bytes(epoch)
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        };
        Hub {
            db,
            live: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(next_session),
            connections: Arc::new(Semaphore::new(MAX_PRE_AUTH)),
            handshakes: Arc::new(Semaphore::new(MAX_PRE_AUTH)),
            downloads: Arc::new(Semaphore::new(MAX_DOWNLOADS)),
            ui_url,
            oidc: false,
            node_url: None,
            node_release_keys: Vec::new(),
            releases: None,
            releases_lock: Mutex::new(()),
            fleet_control: Mutex::new(()),
            tools: None,
            tools_lock: Mutex::new(()),
            fetches: crate::fetch::Fetches::new(None),
            changes: watch::Sender::new(0),
            node_changes: Followed::default(),
            job_changes: Followed::default(),
            touched: watch::Sender::new(0),
            jobs: watch::Sender::new(0),
            egress: watch::Sender::new(0),
            sessions: watch::Sender::new(0),
            client_conns: Arc::new(Semaphore::new(MAX_CLIENT_CONNS)),
            client_requests: Arc::new(Semaphore::new(MAX_CLIENT_REQUESTS)),
            instances: crate::clients::Instances::default(),
            client_changes: watch::Sender::new(0),
            server_changes: watch::Sender::new(0),
            dispatch: crate::jobs::Dispatch::new(None, crate::jobs::DEFAULT_LOST_AFTER, None),
            token_keys: Arc::new(crate::tokens::Keys::new(
                None,
                crate::tokens::DEFAULT_MAX_JOB_TOKEN,
            )),
            quiet: HEARTBEAT * MISSED_HEARTBEATS,
            heartbeat: HEARTBEAT,
            handshake_step: crate::session::HANDSHAKE_STEP,
            handover: crate::update::Handover::default(),
            self_update: std::sync::OnceLock::new(),
            runner_tokens: crate::relays::RunnerTokens::default(),
            media_uploads: Arc::new(Semaphore::new(1)),
            media_renames: Semaphore::new(1),
            media_catalog: crate::media_catalog::Catalog::default(),
            usage: crate::usage::Usages::default(),
            history: None,
            own: crate::health::Own::default(),
            started_at: crate::now_secs(),
            started: Instant::now(),
        }
    }

    /// Keep each node's usage history in `history`.
    pub fn with_history(mut self, history: Arc<crate::history::History>) -> Self {
        self.history = Some(history);
        self
    }

    /// Drop a node's session after `quiet` of silence instead of
    /// [`MISSED_HEARTBEATS`] heartbeats.
    #[cfg(test)]
    pub fn with_quiet(mut self, quiet: Duration) -> Self {
        self.quiet = quiet;
        self
    }

    /// Set the heartbeat and ping interval in whole seconds, as advertised in the welcome.
    /// A silent node's session expires after [`MISSED_HEARTBEATS`] intervals.
    #[cfg(test)]
    pub fn with_heartbeat(mut self, secs: u32) -> Self {
        assert!(secs >= 1, "the protocol promises at least 1s");
        self.heartbeat = Duration::from_secs(secs.into());
        self.quiet = self.heartbeat * MISSED_HEARTBEATS;
        self
    }

    /// The heartbeat interval told to a peer, in seconds.
    pub(crate) fn heartbeat_secs(&self) -> u32 {
        u32::try_from(self.heartbeat.as_secs()).unwrap_or(u32::MAX)
    }

    /// Allow `step` for each handshake message the hub receives.
    #[cfg(test)]
    pub fn with_handshake_step(mut self, step: Duration) -> Self {
        self.handshake_step = step;
        self
    }

    /// Keep registry-token signing keys in `dir` and cap token lifetimes at `max_token`.
    pub fn with_token_keys(mut self, dir: std::path::PathBuf, max_token: Duration) -> Self {
        self.token_keys = Arc::new(crate::tokens::Keys::new(Some(dir), max_token));
        self
    }

    /// This hub, placing jobs and keeping their output in `dir`, losing a job whose node has
    /// been unreachable for `lost_after`, and keeping the records of the newest `history`
    /// ([`crate::jobs::history_count`]).
    pub fn with_jobs(
        mut self,
        dir: std::path::PathBuf,
        lost_after: Duration,
        history: Option<usize>,
    ) -> Result<Self> {
        crate::jobs::output_dir(&dir)?;
        self.dispatch = crate::jobs::Dispatch::new(Some(dir), lost_after, history);
        Ok(self)
    }

    /// This hub, keeping the last `bytes` of a failed job's output when it is settled; 0 keeps
    /// none. After [`Hub::with_jobs`], which sets the default.
    pub fn keeping_failure_output(mut self, bytes: u64) -> Self {
        self.dispatch.kept_failure_output = bytes;
        self
    }

    /// Retain the last `bytes` of output on settlement for jobs that did not fail, within a
    /// cache of `total` bytes; 0 for either keeps none.
    /// Call after [`Hub::with_jobs`], which sets the defaults.
    pub fn keeping_output(mut self, bytes: u64, total: u64) -> Self {
        self.dispatch.kept_output = bytes;
        self.dispatch.kept_output_total = total;
        self
    }

    /// Give a node `within` to answer an offer before it is released and another node asked.
    /// Call after [`Hub::with_jobs`], which sets the default.
    #[cfg(test)]
    pub fn answering_offers_within(mut self, within: Duration) -> Self {
        self.dispatch.offer_timeout = within;
        self
    }

    /// Fail a renewal if the node does not answer within `within`.
    /// Call after [`Hub::with_jobs`], which sets the default.
    #[cfg(test)]
    pub fn answering_renewals_within(mut self, within: Duration) -> Self {
        self.dispatch.renew_timeout = within;
        self
    }

    /// Write a running job's record for a newer egress report alone at most `every`.
    /// Call after [`Hub::with_jobs`], which sets the default.
    #[cfg(test)]
    pub fn writing_egress_every(mut self, every: Duration) -> Self {
        self.dispatch.egress_write_every = every;
        self
    }

    /// Prefer nodes holding a job's image according to `affinity`.
    /// Call after [`Hub::with_jobs`], which sets the default.
    pub fn preferring_warm_images(mut self, affinity: crate::jobs::Affinity) -> Self {
        self.dispatch.affinity = affinity;
        self
    }

    /// Note that something a page shows of node `node_id` may have changed: its report,
    /// heartbeat or session.
    pub(crate) fn changed(&self, node_id: &str) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        self.node_changes.bump(node_id);
    }

    /// Note that something a page shows beyond one node's row may have changed: a release, a
    /// rollout, a node enrolled, renamed or removed, or in local mode the VMs listed.
    pub(crate) fn touch(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        self.touched.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Wake on the next [`Hub::touch`] only.
    pub(crate) fn subscribe_touched(&self) -> watch::Receiver<u64> {
        self.touched.subscribe()
    }

    /// Note that a placed job's record may have changed: one submitted, placed, accepted,
    /// at a new stage, finished, canceled or settled, or records dropped from the history.
    /// Its output is not followed here, but by [`Hub::job_changed`].
    pub(crate) fn jobs_changed(&self) {
        self.jobs.send_modify(|n| *n = n.wrapping_add(1));
        // The Egress page's rows follow the jobs' records.
        self.egress_changed();
    }

    /// Note that a placed job's record changed in memory alone, as a running job's egress report
    /// does until it is written: the job history's pages follow it, not the Egress page's
    /// rows, read from the store.
    pub(crate) fn live_jobs_changed(&self) {
        self.jobs.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Note that the Egress page's rows, their triage or the mutes may have changed.
    pub(crate) fn egress_changed(&self) {
        self.egress.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Wake on the next [`Hub::egress_changed`].
    pub(crate) fn subscribe_egress(&self) -> watch::Receiver<u64> {
        self.egress.subscribe()
    }

    /// How many times [`Hub::egress_changed`] has been called, wrapping.
    pub(crate) fn egress_generation(&self) -> u64 {
        *self.egress.borrow()
    }

    /// Note that placed job `id`'s output grew or its record changed.
    pub(crate) fn job_changed(&self, id: &str) {
        self.job_changes.bump(id);
    }

    /// Wake on the next [`Hub::job_changed`] of job `id`.
    pub(crate) fn subscribe_job(&self, id: &str) -> watch::Receiver<u64> {
        self.job_changes.subscribe(id)
    }

    /// Wake on the next [`Hub::jobs_changed`] only.
    pub(crate) fn subscribe_jobs(&self) -> watch::Receiver<u64> {
        self.jobs.subscribe()
    }

    /// How many times [`Hub::jobs_changed`] has been called, wrapping: a rendering of the
    /// history read at one count holds until the next.
    pub(crate) fn jobs_generation(&self) -> u64 {
        *self.jobs.borrow()
    }

    /// Note that something the GitLab, relays and API keys pages show may have changed: an API
    /// key created, revoked or removed, an instance heard from anew (first since the hub
    /// started, or since memory forgot it), a hello recorded, or instances pruned; a GitLab
    /// server added, removed, rejected or forgotten; a relay connected, disconnected, removed,
    /// or reporting anew.
    pub(crate) fn clients_changed(&self) {
        self.client_changes.send_modify(|n| *n = n.wrapping_add(1));
        self.server_changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Notify GitLab server pages of changes to runners' requests and jobs from a placement pass.
    /// Only server pages show this state.
    pub(crate) fn arbitration_changed(&self) {
        self.server_changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Wake on the next [`Hub::clients_changed`] only.
    pub(crate) fn subscribe_clients(&self) -> watch::Receiver<u64> {
        self.client_changes.subscribe()
    }

    /// Wake on the next [`Hub::clients_changed`] or [`Hub::arbitration_changed`].
    pub(crate) fn subscribe_server(&self) -> watch::Receiver<u64> {
        self.server_changes.subscribe()
    }

    /// Wake on the next [`Hub::changed`] of any node, or [`Hub::touch`].
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Wake on the next [`Hub::changed`] of node `node_id`.
    pub(crate) fn subscribe_node(&self, node_id: &str) -> watch::Receiver<u64> {
        self.node_changes.subscribe(node_id)
    }

    /// How many nodes have an entry in the map [`Hub::subscribe_node`] fills.
    #[cfg(test)]
    pub(crate) fn followed_nodes(&self) -> usize {
        self.node_changes.len()
    }

    /// Note that a web UI session ended.
    pub(crate) fn sessions_changed(&self) {
        self.sessions.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Wake on the next [`Hub::sessions_changed`].
    pub(crate) fn subscribe_sessions(&self) -> watch::Receiver<u64> {
        self.sessions.subscribe()
    }

    /// This hub, signing people in to its web UI through OIDC.
    pub fn with_oidc(mut self) -> Self {
        self.oidc = true;
        self
    }

    /// This hub, advertising `url` as its node endpoint.
    pub fn with_node_url(mut self, url: Option<String>) -> Self {
        self.node_url = url;
        self
    }

    /// This hub, giving each node that enrolls `keys` to check `vk` releases against.
    pub fn with_node_release_keys(mut self, keys: Vec<String>) -> Self {
        self.node_release_keys = keys;
        self
    }

    /// `[nodes] release_keys`: what a target release must be signed by, when any.
    pub fn node_release_keys(&self) -> &[String] {
        &self.node_release_keys
    }

    /// This hub, keeping release binaries in `dir`.
    pub fn with_releases(mut self, dir: std::path::PathBuf) -> Self {
        self.releases = Some(dir);
        self
    }

    /// This hub, keeping tools definitions in `dir`.
    pub fn with_tools(mut self, dir: std::path::PathBuf) -> Self {
        self.tools = Some(dir);
        self
    }

    /// Where tools definitions are kept.
    pub fn tools_dir(&self) -> Result<&std::path::Path> {
        self.tools
            .as_deref()
            .context("this hub keeps no tools definitions")
    }

    /// One tools definition add or remove at a time, as [`Hub::releases_lock`] is for releases.
    pub(crate) fn tools_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.tools_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// This hub, fetching releases from `source`; `None` fetches none.
    pub fn with_release_source(mut self, source: Option<crate::fetch::Source>) -> Self {
        self.fetches = crate::fetch::Fetches::new(source);
        self
    }

    /// Where release binaries are kept.
    pub fn releases_dir(&self) -> Result<&std::path::Path> {
        self.releases
            .as_deref()
            .context("this hub keeps no releases")
    }

    /// An operator's pause, resume or abort of a fleet update, or its request that the hub
    /// update itself, one at a time: once a pause or an abort returns, no hub update it did not
    /// see under way starts. Poisoning is ignored, as for [`Hub::releases_lock`].
    pub(crate) fn fleet_control(&self) -> std::sync::MutexGuard<'_, ()> {
        self.fleet_control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One release add or remove at a time. A panic while it was held left nothing it guards
    /// half-changed that a later holder could trip on, so poisoning is ignored.
    pub(crate) fn releases_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.releases_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Register `node_id`'s new session, ending any older one: a node runs one `vk node`, so
    /// a second session is either its restart or its reconnect racing the old socket's
    /// teardown, and the newer one is the node's current state either way.
    pub(crate) fn open_session(&self, node_id: &str) -> (u64, Arc<Ending>) {
        self.open_peer_session(node_id, PeerKind::Node)
    }

    /// [`Hub::open_session`] for peer `id` of `kind`.
    pub(crate) fn open_peer_session(&self, id: &str, kind: PeerKind) -> (u64, Arc<Ending>) {
        let session = self.next_session.fetch_add(1, Ordering::Relaxed);
        let ending = Arc::new(Ending::default());
        let old = self.dispatch.with_session_change(|| {
            self.lock_live().insert(
                id.to_string(),
                Live {
                    session,
                    kind,
                    last_heard: Instant::now(),
                    heartbeat_received: None,
                    ending: ending.clone(),
                },
            )
        });
        if let Some(old) = old {
            // `notify_one` stores a permit, so an old session between two awaits still sees it.
            old.ending.notify.notify_one();
        }
        self.changed(id);
        (session, ending)
    }

    /// Tell `node_id`'s session, if it has one, to send what changed. A node with none gets it
    /// when it next connects.
    pub(crate) fn kick(&self, node_id: &str) {
        if let Some(live) = self.lock_live().get(node_id) {
            live.ending.kick.notify_one();
        }
    }

    /// End the session for an unanswered offer so the node reconnects and reports what it
    /// holds. Leave a newer session untouched.
    pub(crate) fn end_unanswering_session(&self, node_id: &str, session: u64) {
        if let Some(live) = self.lock_live().get(node_id)
            && live.session == session
        {
            live.ending.unanswered.store(true, Ordering::Relaxed);
            live.ending.notify.notify_one();
        }
    }

    /// End `node_id`'s session, if it has one, as revoked. The caller has removed the node.
    /// Its last hour of usage goes too; its usage history stays until it expires.
    pub(crate) fn revoke(&self, node_id: &str) {
        self.revoke_host(&crate::usage::Source::node(node_id));
    }

    /// After removal, revoke the registry's active session and discard its last hour of
    /// samples. Stored usage history expires normally.
    pub(crate) fn revoke_registry(&self, id: &str) {
        self.revoke_host(&crate::usage::Source::registry(id));
    }

    /// After removal, revoke the relay's active session and discard its last hour of samples.
    /// Stored usage history expires normally.
    pub(crate) fn revoke_relay(&self, id: &str) {
        self.revoke_host(&crate::usage::Source::relay(id));
    }

    fn revoke_host(&self, source: &crate::usage::Source) {
        let ended = {
            // Under the sessions' lock, so a heartbeat its session is taking cannot bring the
            // usage back ([`Hub::record_host_usage`]).
            let mut live = self.lock_live();
            self.usage.forget(source);
            if let Some(node_id) = source.node_id()
                && let Some(history) = &self.history
            {
                history.forget_jobs(node_id);
            }
            live.remove(&source.id)
        };
        if let Some(live) = ended {
            live.ending.revoked.store(true, Ordering::Relaxed);
            live.ending.notify.notify_one();
        }
        self.changed(&source.id);
    }

    /// Take the usage counters out of `heartbeat`, received now by `session` of `node_id`, and
    /// record them if the session is still the node's.
    pub(crate) fn record_usage(
        &self,
        node_id: &str,
        session: u64,
        heartbeat: &mut vk_hub_proto::Heartbeat,
    ) {
        let Some(usage) = heartbeat.usage.take() else {
            return;
        };
        let gauges = crate::usage::Gauges {
            mem_available_mib: heartbeat.mem_available_mib,
            admission: heartbeat.admission.clone(),
        };
        let source = crate::usage::Source::node(node_id);
        self.record_host_usage(&source, session, usage, gauges);
    }

    /// Record `source`'s usage and gauges at receipt if `session` is still current.
    pub(crate) fn record_host_usage(
        &self,
        source: &crate::usage::Source,
        session: u64,
        mut usage: vk_hub_proto::Usage,
        gauges: crate::usage::Gauges,
    ) {
        crate::store::bound_usage(&mut usage);
        let at = Instant::now();
        let live = self.lock_live();
        if live.get(&source.id).is_some_and(|l| l.session == session)
            && let Some(sample) = self.usage.record(source, usage, gauges, at, self.heartbeat)
            && let Some(history) = &self.history
        {
            history.add(source, &sample, crate::history::now_ms());
        }
    }

    /// Record a registry's store gauges over the `span` since its previous heartbeat, apart
    /// from its host counters, if `session` is still current.
    pub(crate) fn record_storage(
        &self,
        source: &crate::usage::Source,
        session: u64,
        storage: crate::usage::Storage,
        span: Duration,
    ) {
        self.record_gauges(source, session, span, |s| s.storage = Some(storage));
    }

    /// Record a relay's load over the `span` since its previous heartbeat, apart from its host
    /// counters, if `session` is still current.
    pub(crate) fn record_relay_load(
        &self,
        source: &crate::usage::Source,
        session: u64,
        load: crate::usage::RelayLoad,
        span: Duration,
    ) {
        self.record_gauges(source, session, span, |s| s.relay = Some(load));
    }

    /// Record the gauges `fill` sets over `span`, if `session` is still current.
    fn record_gauges(
        &self,
        source: &crate::usage::Source,
        session: u64,
        span: Duration,
        fill: impl FnOnce(&mut crate::usage::Sample),
    ) {
        let Some(history) = &self.history else {
            return;
        };
        let mut sample = crate::usage::Sample {
            at: Instant::now(),
            joined: true,
            span,
            cpu: None,
            stall: None,
            disks: Box::default(),
            nics: Box::default(),
            mem_available_mib: None,
            mem_total_mib: None,
            cpus: None,
            admission: None,
            storage: None,
            health: None,
            relay: None,
        };
        fill(&mut sample);
        let live = self.lock_live();
        if live.get(&source.id).is_some_and(|l| l.session == session) {
            history.add_gauges(source, &sample, crate::history::now_ms());
        }
    }

    /// Record `source`'s host inventory on receipt if `session` is still current.
    pub(crate) fn host_inventory(
        &self,
        source: &crate::usage::Source,
        session: u64,
        host: &vk_hub_proto::Host,
    ) {
        let live = self.lock_live();
        if live.get(&source.id).is_some_and(|l| l.session == session) {
            (self.usage).hardware(source, host.cpus, host.mem_total_mib, host.nics.as_deref());
        }
    }

    /// Note the CI jobs `report`, received now by `session` of `node_id`, lists, if the
    /// session is still the node's: those no longer listed ended.
    pub(crate) fn record_jobs(&self, node_id: &str, session: u64, report: &vk_hub_proto::Report) {
        let (Some(history), Some(listed)) = (&self.history, &report.workloads) else {
            return;
        };
        // A node lists its CI jobs first: all of them it could read unless they fill the
        // list.
        let whole = !report.workloads_partial
            && (report.workloads_omitted == 0
                || (listed.iter()).any(|w| w.kind != vk_hub_proto::WorkloadKind::CiJob));
        let live = self.lock_live();
        if live.get(node_id).is_some_and(|l| l.session == session) {
            history.listed(node_id, listed, whole, crate::history::now_ms());
        }
    }

    /// Note what `heartbeat`, received now by `session` of `node_id`, says of the node's CI
    /// jobs, if the session is still the node's.
    pub(crate) fn sample_jobs(
        &self,
        node_id: &str,
        session: u64,
        heartbeat: &vk_hub_proto::Heartbeat,
    ) {
        let Some(history) = &self.history else {
            return;
        };
        let live = self.lock_live();
        if live.get(node_id).is_some_and(|l| l.session == session) {
            history.heartbeat(
                node_id,
                &heartbeat.workload_mem_bytes,
                heartbeat.workload_mem_measured.as_ref(),
                crate::history::now_ms(),
            );
        }
    }

    /// Note what `inventory`, received now by `session` of `node_id`, says for its usage, if
    /// the session is still the node's.
    pub(crate) fn usage_inventory(
        &self,
        node_id: &str,
        session: u64,
        inventory: &vk_hub_proto::Inventory,
    ) {
        let live = self.lock_live();
        if live.get(node_id).is_some_and(|l| l.session == session) {
            self.usage.inventory(node_id, inventory);
        }
    }

    /// Note that `session` heard from its node.
    pub(crate) fn heard(&self, node_id: &str, session: u64) {
        if let Some(live) = self.lock_live().get_mut(node_id)
            && live.session == session
        {
            live.last_heard = Instant::now();
        }
    }

    /// Note that `session` stored a heartbeat of its relay, received `at`.
    pub(crate) fn heartbeat_stored(&self, node_id: &str, session: u64, at: tokio::time::Instant) {
        if let Some(live) = self.lock_live().get_mut(node_id)
            && live.session == session
        {
            live.heartbeat_received = Some(at);
        }
    }

    /// Each relay's live session and latest stored heartbeat's receipt time.
    /// Receipts are recorded after storage. Read them before the relay rows so no receipt
    /// refers to a newer heartbeat than its row.
    pub(crate) fn heartbeat_receipts(&self) -> HashMap<String, (u64, tokio::time::Instant)> {
        self.lock_live()
            .iter()
            .filter_map(|(id, l)| Some((id.clone(), (l.session, l.heartbeat_received?))))
            .collect()
    }

    /// The current session's epoch, if connected.
    pub(crate) fn current_session(&self, node_id: &str) -> Option<u64> {
        self.lock_live().get(node_id).map(|l| l.session)
    }

    /// Whether `session` is still `node_id`'s: neither superseded nor revoked.
    pub(crate) fn is_current(&self, node_id: &str, session: u64) -> bool {
        self.lock_live()
            .get(node_id)
            .is_some_and(|l| l.session == session)
    }

    /// Remove `session`, unless a newer one has already taken its place.
    pub(crate) fn close_session(&self, node_id: &str, session: u64) {
        let removed = {
            let mut live = self.lock_live();
            let ours = live.get(node_id).is_some_and(|l| l.session == session);
            if ours {
                live.remove(node_id);
            }
            ours
        };
        if removed {
            self.changed(node_id);
        }
    }

    /// The sessions held, by kind: nodes', registries' and relays'.
    pub(crate) fn sessions_by_kind(&self) -> [u32; 3] {
        let mut by = [0u32; 3];
        for live in self.lock_live().values() {
            let at = match live.kind {
                PeerKind::Node => 0,
                PeerKind::Registry => 1,
                PeerKind::Relay => 2,
            };
            by[at] = by[at].saturating_add(1);
        }
        by
    }

    /// Whether `node_id` has a session whose node is still heard from.
    pub fn reach(&self, node_id: &str) -> Reach {
        match self.lock_live().get(node_id) {
            Some(l) if l.last_heard.elapsed() <= self.quiet => Reach::Connected,
            _ => Reach::Unreachable,
        }
    }

    /// The map of sessions. A panic while it was held left nothing half-written worth
    /// refusing over — each entry is replaced whole — so poisoning is ignored.
    fn lock_live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Live>> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl crate::store::Sessions for Hub {
    fn connected(&self, id: &str) -> bool {
        self.reach(id) == Reach::Connected
    }

    fn current(&self, id: &str, recorded: Option<u64>) -> bool {
        self.lock_live()
            .get(id)
            .is_some_and(|l| Some(l.session) == recorded && l.last_heard.elapsed() <= self.quiet)
    }
}

/// A change counter for each of the things pages follow one at a time, by key. An entry
/// exists while someone follows it: those no page follows any more are dropped when one is
/// bumped or another is followed, so following one leaves the map no larger than the streams
/// open, plus that one.
#[derive(Default)]
struct Followed(Mutex<HashMap<String, watch::Sender<u64>>>);

impl Followed {
    /// Wake those following `key`, if any do.
    fn bump(&self, key: &str) {
        let mut followed = self.lock();
        if let Some(tx) = followed.get(key) {
            if tx.receiver_count() == 0 {
                followed.remove(key);
            } else {
                tx.send_modify(|n| *n = n.wrapping_add(1));
            }
        }
    }

    /// Wake on the next [`Followed::bump`] of `key`.
    fn subscribe(&self, key: &str) -> watch::Receiver<u64> {
        let mut followed = self.lock();
        followed.retain(|_, tx| tx.receiver_count() > 0);
        followed
            .entry(key.to_string())
            .or_insert_with(|| watch::Sender::new(0))
            .subscribe()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, watch::Sender<u64>>> {
        // Senders are inserted and removed whole, so a panic leaves no partial entry.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Bind `addr` with a backlog sized for a fleet reconnecting at once.
pub fn listen(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(LISTEN_BACKLOG)
}

/// The TLS keying material a session's auth is bound to ([`vk_hub_proto::Channel`]), or
/// `None` on plain TCP.
pub(crate) type Exported = Option<[u8; vk_hub_proto::TLS_EXPORTER_LEN]>;

/// A connection's byte stream, TLS or plain, as one type, so one accept loop serves both.
pub(crate) trait Stream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type Io = TokioIo<Box<dyn Stream>>;

/// A connection's place among the unauthenticated ones, which it gives up once it has proved
/// who it is and goes on to hold the connection for longer: a node downloading a release.
pub(crate) type PreAuth = Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>;

/// Serve nodes on `listener` until the process ends.
pub async fn serve(listener: TcpListener, tls: Option<TlsAcceptor>, hub: Arc<Hub>) -> Result<()> {
    let permits = hub.connections.clone();
    let gate = hub.handover.gate.clone();
    let counted = hub.clone();
    accept(
        listener,
        tls,
        permits,
        gate,
        true,
        move || counted.own.counters.refused(crate::health::Pool::PreAuth),
        move |io, peer, exported, permit, http| {
            serve_conn(io, hub.clone(), peer, exported, permit, http)
        },
    )
    .await
}

/// The HTTP a connection speaks: HTTP/1.1, or HTTP/2 for a relay's connection, negotiated as
/// [`gitlab::ALPN`] over TLS or told by its preface over plain TCP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Http {
    V1,
    V2,
}

/// HTTP/2's connection preface (RFC 9113 §3.4), which no HTTP/1.1 request starts with.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Whether a plain connection opens with HTTP/2's preface (h2c with prior knowledge), told from
/// its first bytes without consuming them. `None` for one closed, failed or too slow to say.
async fn h2c_preface(stream: &tokio::net::TcpStream) -> Option<bool> {
    let peek = async {
        let mut buf = [0u8; H2_PREFACE.len()];
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            if !H2_PREFACE.starts_with(buf.get(..n)?) {
                return Some(false);
            }
            if n == H2_PREFACE.len() {
                return Some(true);
            }
            // Part of the preface came: wait for the rest, which a peek does not.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(PRE_AUTH_TIMEOUT, peek)
        .await
        .ok()
        .flatten()
}

/// Accept on `listener` until the process ends, while `gate` is open: closed, connections wait
/// in the listener's backlog. Complete any TLS handshake within [`PRE_AUTH_TIMEOUT`] before
/// calling `conn`, holding a permit for the connection's lifetime unless `conn` gives it up
/// ([`PreAuth`]), and telling it whether it speaks HTTP/2: over TLS when it negotiated
/// [`gitlab::ALPN`], and over plain TCP, with `h2c`, when it opens with HTTP/2's preface.
/// Close excess connections immediately, calling `full` for each.
pub(crate) async fn accept<F, Fut>(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    permits: Arc<Semaphore>,
    gate: vk_peer::handoff::Gate,
    h2c: bool,
    full: impl Fn(),
    conn: F,
) -> Result<()>
where
    F: Fn(Io, SocketAddr, Exported, PreAuth, Http) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let conn = Arc::new(conn);
    loop {
        // Counted from accept on, TLS handshake included: a gate drained has none of these.
        let (accepted, live) = gate.accept(|| listener.accept()).await;
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                // EMFILE and friends persist; a bare retry would spin.
                eprintln!("vk-hub: accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // Queuing excess connections would still consume resources.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            full();
            drop(stream);
            continue;
        };
        let permit: PreAuth = Arc::new(Mutex::new(Some(permit)));
        let tls = tls.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let _live = live;
            match tls {
                Some(acceptor) => {
                    match tokio::time::timeout(PRE_AUTH_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => {
                            let mut exported = [0u8; vk_hub_proto::TLS_EXPORTER_LEN];
                            if let Err(e) = stream.get_ref().1.export_keying_material(
                                &mut exported,
                                vk_hub_proto::TLS_EXPORTER_LABEL,
                                None,
                            ) {
                                eprintln!("vk-hub: {peer}: exporting TLS keying material: {e}");
                                return;
                            }
                            let http = if stream.get_ref().1.alpn_protocol() == Some(gitlab::ALPN) {
                                Http::V2
                            } else {
                                Http::V1
                            };
                            let io: Box<dyn Stream> = Box::new(stream);
                            conn(TokioIo::new(io), peer, Some(exported), permit.clone(), http)
                                .await;
                        }
                        Ok(Err(e)) => eprintln!("vk-hub: {peer}: TLS handshake error: {e}"),
                        Err(_) => eprintln!("vk-hub: {peer}: TLS handshake timed out"),
                    }
                }
                None => {
                    let http = if !h2c {
                        Http::V1
                    } else {
                        match h2c_preface(&stream).await {
                            Some(true) => Http::V2,
                            Some(false) => Http::V1,
                            None => return,
                        }
                    };
                    let io: Box<dyn Stream> = Box::new(stream);
                    conn(TokioIo::new(io), peer, None, permit.clone(), http).await;
                }
            }
            drop(permit);
        });
    }
}

/// What a connection's requests share: whether it serves a download, its [`PreAuth`], its place
/// among the clients' once a client API key was checked on it, and, for a relay's HTTP/2
/// connection, what it is to that relay.
#[derive(Clone)]
struct ConnState {
    downloading: Arc<AtomicBool>,
    permit: PreAuth,
    client: Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>,
    relay: Option<RelayConn>,
}

/// What a relay's HTTP/2 connection is to its relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    /// Nothing yet: it serves its relay's session alone.
    Fresh,
    /// Its session is in its handshake.
    Opening,
    /// Its session's, marked before the welcome: it serves that relay's requests while the
    /// session is current.
    Bound {
        relay: String,
        hostname: String,
        session: u64,
    },
    /// Its session ended: it serves nothing new and closes.
    Ended,
}

/// A relay's HTTP/2 connection, shared by its requests and its session: the session
/// authenticates the connection, which then lives as long as the session.
#[derive(Clone)]
pub(crate) struct RelayConn(Arc<RelayConnInner>);

struct RelayConnInner {
    binding: watch::Sender<Binding>,
    /// The connection's place among the unauthenticated ones, given up once it is bound.
    permit: PreAuth,
}

impl RelayConn {
    fn new(permit: PreAuth) -> Self {
        RelayConn(Arc::new(RelayConnInner {
            binding: watch::Sender::new(Binding::Fresh),
            permit,
        }))
    }

    fn binding(&self) -> Binding {
        self.0.binding.borrow().clone()
    }

    /// Take the connection for its session: whether it had none.
    fn open(&self) -> bool {
        self.0.binding.send_if_modified(|b| {
            let fresh = *b == Binding::Fresh;
            if fresh {
                *b = Binding::Opening;
            }
            fresh
        })
    }

    /// Mark the connection as relay `relay`'s, of session `session`: its requests are served as
    /// that relay's from now on, and it no longer counts among the unauthenticated.
    pub(crate) fn bind(&self, relay: &str, hostname: &str, session: u64) {
        let bound = self.0.binding.send_if_modified(|b| {
            let opening = *b == Binding::Opening;
            if opening {
                *b = Binding::Bound {
                    relay: relay.to_string(),
                    hostname: hostname.to_string(),
                    session,
                };
            }
            opening
        });
        if bound {
            drop(
                self.0
                    .permit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            );
        }
    }

    /// End the connection with its session: it takes no new request, and closes once those
    /// accepted are answered.
    pub(crate) fn end(&self) {
        self.0.binding.send_replace(Binding::Ended);
    }

    /// Once the session has ended.
    async fn ended(&self) {
        let mut rx = self.0.binding.subscribe();
        // The sender lives as long as `self`, so this cannot fail.
        let _ = rx.wait_for(|b| *b == Binding::Ended).await;
    }
}

/// Ends a relay's connection when dropped, however its session task ends.
struct EndsConn(Option<RelayConn>);

impl Drop for EndsConn {
    fn drop(&mut self) {
        if let Some(conn) = &self.0 {
            conn.end();
        }
    }
}

impl ConnState {
    /// Count the connection among the clients', no longer among the unauthenticated: whether
    /// there was room for it.
    fn claim_client(&self, hub: &Hub) -> bool {
        let mut client = self
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if client.is_none() {
            let Ok(permit) = hub.client_conns.clone().try_acquire_owned() else {
                return false;
            };
            *client = Some(permit);
            drop(
                self.permit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            );
        }
        true
    }

    fn is_client(&self) -> bool {
        self.client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

async fn serve_conn(
    io: Io,
    hub: Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    permit: PreAuth,
    http: Http,
) {
    let relay = (http == Http::V2).then(|| RelayConn::new(permit.clone()));
    let state = ConnState {
        downloading: Arc::new(AtomicBool::new(false)),
        permit,
        client: Arc::new(Mutex::new(None)),
        relay: relay.clone(),
    };
    let downloading = state.downloading.clone();
    let conn_state = state.clone();
    let hub_gate = hub.handover.gate.clone();
    let started = vk_peer::handoff::Started::new();
    let svc = {
        let started = started.clone();
        service_fn(move |req| {
            started.mark();
            handle(req, hub.clone(), peer, exported, state.clone())
        })
    };
    // Asked to end, after the requests it serves or the first it makes, when the hub hands
    // over to a release.
    if let Some(relay) = relay {
        // A relay's session, as a WebSocket over the extended CONNECT (RFC 8441), and its
        // client API requests beside it. Pings find a relay gone; graceful shutdown lets the
        // requests in flight end.
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .enable_connect_protocol()
            .max_concurrent_streams(MAX_CLIENT_STREAMS)
            .max_header_list_size(MAX_H2_HEADER_LIST)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .keep_alive_interval(Some(H2_PING_INTERVAL))
            .keep_alive_timeout(H2_PING_TIMEOUT);
        let conn = hub_gate.serve(builder.serve_connection(io, svc), started, |c| {
            c.graceful_shutdown()
        });
        drive_relay(conn, peer, &relay).await;
    } else {
        // `with_upgrades`: a WebSocket is an HTTP/1.1 upgrade, handed over once the 101 is
        // out, which is also when this future ends. The header timeout needs the timer: hyper
        // panics on one set without it. Between a client's requests, it closes one left idle.
        let conn = hub_gate.serve(
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(PRE_AUTH_TIMEOUT)
                .serve_connection(io, svc)
                .with_upgrades(),
            started,
            |c| c.graceful_shutdown(),
        );
        drive(conn, peer, &downloading, &conn_state).await;
    }
}

/// Serve an HTTP/1.1 connection to its end, bounded: a node makes one request on it, an
/// enrollment, an upgrade or a download, so one kept idle is only one held open. An
/// authenticated download gets [`DOWNLOAD_TIMEOUT`] more, and a client whose key was checked
/// [`CLIENT_LIFETIME`].
async fn drive<C>(
    mut conn: vk_peer::handoff::Graceful<C>,
    peer: SocketAddr,
    downloading: &AtomicBool,
    state: &ConnState,
) where
    C: std::future::Future<Output = hyper::Result<()>>,
{
    let ended = match tokio::time::timeout(PRE_AUTH_TIMEOUT * 3, &mut conn).await {
        Ok(ended) => Some(ended),
        Err(_) if downloading.load(Ordering::Relaxed) => {
            tokio::time::timeout(DOWNLOAD_TIMEOUT, conn).await.ok()
        }
        Err(_) if state.is_client() => {
            match tokio::time::timeout(CLIENT_LIFETIME, &mut conn).await {
                Ok(ended) => Some(ended),
                Err(_) => {
                    conn.shut_down();
                    tokio::time::timeout(CLIENT_DRAIN, conn).await.ok()
                }
            }
        }
        Err(_) => None,
    };
    match ended {
        // A client's connection left idle between its requests, closed as intended.
        Some(Err(e)) if e.is_timeout() && state.is_client() => {}
        Some(Err(e)) => eprintln!("vk-hub: {peer}: connection error: {e}"),
        _ => {}
    }
}

/// Serve a relay's HTTP/2 connection to its end: dropped unless its session is up within three
/// [`PRE_AUTH_TIMEOUT`]s, as an HTTP/1.1 connection is, then served as long as the session
/// lasts. Once it ends, the connection takes no new request (GOAWAY) and closes when those
/// accepted are answered, within [`CLIENT_DRAIN`]. A relay that stopped answering pings is
/// logged: it vanished.
async fn drive_relay<C>(
    mut conn: vk_peer::handoff::Graceful<C>,
    peer: SocketAddr,
    relay: &RelayConn,
) where
    C: std::future::Future<Output = hyper::Result<()>>,
{
    let unbound = tokio::time::sleep(PRE_AUTH_TIMEOUT * 3);
    tokio::pin!(unbound);
    let mut waiting = true;
    let ended = loop {
        tokio::select! {
            ended = &mut conn => break Some(ended),
            () = &mut unbound, if waiting => {
                if matches!(relay.binding(), Binding::Fresh | Binding::Opening) {
                    break None;
                }
                waiting = false;
            }
            () = relay.ended() => {
                conn.shut_down();
                break tokio::time::timeout(CLIENT_DRAIN, conn).await.ok();
            }
        }
    };
    if let Some(Err(e)) = ended {
        eprintln!("vk-hub: {peer}: relay connection error: {e}");
    }
}

async fn handle(
    req: Request<Incoming>,
    hub: Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    state: ConnState,
) -> Result<Response<Body>, Infallible> {
    if let Some(relay) = &state.relay {
        return Ok(relay_request(req, &hub, peer, exported, relay).await);
    }
    let resp = match (req.method(), req.uri().path()) {
        (&Method::POST, ENROLL_PATH) => enroll(req, &hub, peer, PeerKind::Node).await,
        (&Method::POST, registry::ENROLL_PATH) => enroll(req, &hub, peer, PeerKind::Registry).await,
        (&Method::POST, gitlab::ENROLL_PATH) => enroll(req, &hub, peer, PeerKind::Relay).await,
        (&Method::GET, NODE_PATH) => Ok(upgrade(req, hub, peer, exported, PeerKind::Node)),
        (&Method::GET, registry::SESSION_PATH) => {
            Ok(upgrade(req, hub, peer, exported, PeerKind::Registry))
        }
        (&Method::GET, gitlab::SESSION_PATH) => {
            Ok(upgrade(req, hub, peer, exported, PeerKind::Relay))
        }
        (&Method::GET, path) if path.starts_with(registry::RELEASE_PATH) => {
            download(
                &req,
                &hub,
                peer,
                exported,
                &state,
                Download::RegistryRelease,
            )
            .await
        }
        (&Method::GET, path) if path.starts_with(gitlab::RELEASE_PATH) => {
            download(&req, &hub, peer, exported, &state, Download::RelayRelease).await
        }
        (&Method::GET, path) if path.starts_with(RELEASE_PATH) => {
            download(&req, &hub, peer, exported, &state, Download::Release).await
        }
        (&Method::GET, path) if path.starts_with(TOOLS_PATH) => {
            download(&req, &hub, peer, exported, &state, Download::Tools).await
        }
        (_, path) if crate::client::is_client_path(path) => {
            Ok(client(req, &hub, exported, &state).await)
        }
        _ => Ok(error(StatusCode::NOT_FOUND, "no such endpoint")),
    };
    Ok(resp.unwrap_or_else(|e| {
        eprintln!("vk-hub: {peer}: {e:#}");
        error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }))
}

/// A client API request: its key, or its relay and signed time, checked before anything else
/// is read, and its body read and a relay's signature checked before the connection counts
/// among the clients'.
async fn client(
    req: Request<Incoming>,
    hub: &Arc<Hub>,
    exported: Exported,
    state: &ConnState,
) -> Response<Body> {
    let Ok(_in_flight) = hub.client_requests.try_acquire() else {
        hub.own
            .counters
            .refused(crate::health::Pool::ClientRequests);
        return unavailable("too many client requests");
    };
    let claimed = match crate::client::authenticate(req.headers(), hub).await {
        Ok(c) => c,
        Err(e) => return e.response(),
    };
    let describes =
        req.method() == Method::POST && req.uri().path() == vk_hub_proto::client::CLIENTS_PATH;
    // Under the connection's unauthenticated permit until a relay's signature checks.
    let admitted = match crate::client::admit(req, claimed, exported).await {
        Ok(a) => a,
        Err(e) => return e.response(),
    };
    if !state.claim_client(hub) {
        hub.own
            .counters
            .refused(crate::health::Pool::ClientConnections);
        return unavailable("too many client connections");
    }
    // An instance's description naming no instance in its header is recorded under the one
    // its body names. A relay's contacts are its session's.
    let principal = &admitted.principal;
    if !principal.is_relay() && (principal.instance.is_some() || !describes) {
        crate::clients::seen(hub, principal, crate::now_secs());
    }
    crate::client::serve(admitted, hub).await
}

/// A client API answer `unavailable`, to be retried in a second.
fn unavailable(what: &str) -> Response<Body> {
    crate::client::ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        vk_hub_proto::client::ErrorCode::Unavailable,
        what,
    )
    .retry_after(1)
    .response()
}

/// A client API answer `forbidden`.
fn forbidden(what: &str) -> Response<Body> {
    crate::client::ApiError::new(
        StatusCode::FORBIDDEN,
        vk_hub_proto::client::ErrorCode::Forbidden,
        what,
    )
    .response()
}

/// A request on a relay's HTTP/2 connection: before its session, that session's `CONNECT`
/// alone; once the session marked it, that relay's client API requests, unsigned, while the
/// session is current; once the session ended, nothing.
async fn relay_request(
    req: Request<Incoming>,
    hub: &Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    relay: &RelayConn,
) -> Response<Body> {
    let connect = req.method() == Method::CONNECT;
    match relay.binding() {
        Binding::Fresh if connect && req.uri().path() == gitlab::SESSION_PATH => {
            connect_session(req, hub, peer, exported, relay)
        }
        Binding::Fresh | Binding::Opening => {
            forbidden("this connection serves its relay's session before anything else")
        }
        _ if connect => forbidden("a connection carries one session"),
        Binding::Ended => unavailable("this connection's session has ended: dial again"),
        Binding::Bound {
            relay: id,
            hostname,
            session,
        } => {
            if !hub.is_current(&id, session) {
                return unavailable("this connection's session has ended: dial again");
            }
            if !crate::client::is_client_path(req.uri().path()) {
                return forbidden("this connection serves its relay's client API requests alone");
            }
            let Ok(_in_flight) = hub.client_requests.try_acquire() else {
                hub.own
                    .counters
                    .refused(crate::health::Pool::ClientRequests);
                return unavailable("too many client requests");
            };
            let principal = crate::store::ApiPrincipal {
                id,
                name: hostname,
                instance: None,
                kind: crate::store::PrincipalKind::Relay {
                    session: Some(session),
                },
            };
            crate::client::serve_relay(req, hub, principal).await
        }
    }
}

/// `POST /v1/enroll`: check the node's proof of its key, then spend the token on it.
/// `POST /v1/registry/enroll` does the same for a registry, and `POST /v1/gitlab/enroll` for
/// a relay, each with a token issued for one.
async fn enroll(
    req: Request<Incoming>,
    hub: &Hub,
    peer: SocketAddr,
    kind: PeerKind,
) -> Result<Response<Body>> {
    // Capped while reading: a chunked body declares no length to check up front. Timed,
    // since the header timeout ends with the headers. Even if the declared length
    // exceeds the cap, read up to the cap so the peer can finish sending before
    // the reply. A timeout in that case still means 413.
    let declared = hyper::body::Body::size_hint(req.body()).lower();
    let too_large = declared > vk_hub_proto::MAX_MESSAGE as u64;
    let body = match tokio::time::timeout(
        PRE_AUTH_TIMEOUT,
        http_body_util::Limited::new(req.into_body(), vk_hub_proto::MAX_MESSAGE).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => return Ok(error(StatusCode::PAYLOAD_TOO_LARGE, "body too large")),
        Err(_) if too_large => {
            return Ok(error(StatusCode::PAYLOAD_TOO_LARGE, "body too large"));
        }
        Err(_) => return Ok(error(StatusCode::REQUEST_TIMEOUT, "body too slow")),
    };
    let Ok(ask) = serde_json::from_slice::<EnrollRequest>(&body) else {
        return Ok(error(StatusCode::BAD_REQUEST, "not an enrollment request"));
    };
    // Lowercase only, so the uniqueness check compares the one spelling of each key.
    let Some(public_key) = from_hex_lower::<PUBLIC_KEY_LEN>(&ask.public_key) else {
        return Ok(error(StatusCode::BAD_REQUEST, "malformed public key"));
    };
    let Some(signature) = from_hex_lower::<SIGNATURE_LEN>(&ask.signature) else {
        return Ok(error(StatusCode::BAD_REQUEST, "malformed signature"));
    };
    if !crate::verify(
        &public_key,
        &vk_hub_proto::enroll_message(&ask.token, &public_key),
        &signature,
    ) {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "the signature does not match the key",
        ));
    }
    match kind {
        PeerKind::Registry => return enroll_registry(hub, peer, ask).await,
        PeerKind::Relay => return enroll_relay(hub, peer, ask).await,
        PeerKind::Node => {}
    }
    let db = hub.db.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let actor = format!("peer {peer}");
        db.enroll(
            &ask.token,
            &ask.public_key,
            &ask.hostname,
            &actor,
            crate::now_secs(),
        )
    })
    .await
    .context("running an enrollment")??;
    let release_keys = hub.node_release_keys.clone();
    Ok(match outcome {
        Enrollment::Enrolled { node_id } => {
            eprintln!("vk-hub: {peer}: enrolled node {node_id}");
            hub.touch();
            json(
                StatusCode::OK,
                &EnrollResponse {
                    node_id,
                    release_keys,
                },
            )
        }
        Enrollment::Reenrolled { node_id } => {
            eprintln!("vk-hub: {peer}: node {node_id} enrolled again with its pinned key");
            json(
                StatusCode::OK,
                &EnrollResponse {
                    node_id,
                    release_keys,
                },
            )
        }
        Enrollment::BadToken => error(
            StatusCode::FORBIDDEN,
            "the enrollment token is unknown, used or expired",
        ),
    })
}

/// A registry's enrollment, its proof of its key already checked.
async fn enroll_registry(
    hub: &Hub,
    peer: SocketAddr,
    ask: EnrollRequest,
) -> Result<Response<Body>> {
    let db = hub.db.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let actor = format!("peer {peer}");
        db.enroll_registry(
            &ask.token,
            &ask.public_key,
            &ask.hostname,
            &actor,
            crate::now_secs(),
        )
    })
    .await
    .context("running an enrollment")??;
    Ok(match outcome {
        RegistryEnrollment::Enrolled { id } => {
            eprintln!("vk-hub: {peer}: enrolled registry {id}");
            hub.touch();
            json(
                StatusCode::OK,
                &registry::EnrollResponse { registry_id: id },
            )
        }
        RegistryEnrollment::Reenrolled { id } => {
            eprintln!("vk-hub: {peer}: registry {id} enrolled again with its pinned key");
            json(
                StatusCode::OK,
                &registry::EnrollResponse { registry_id: id },
            )
        }
        RegistryEnrollment::BadToken => error(
            StatusCode::FORBIDDEN,
            "the enrollment token is unknown, used, expired, or not issued for a registry",
        ),
    })
}

/// A relay's enrollment, its proof of its key already checked.
async fn enroll_relay(hub: &Hub, peer: SocketAddr, ask: EnrollRequest) -> Result<Response<Body>> {
    let db = hub.db.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let actor = format!("peer {peer}");
        db.enroll_relay(
            &ask.token,
            &ask.public_key,
            &ask.hostname,
            &actor,
            crate::now_secs(),
        )
    })
    .await
    .context("running an enrollment")??;
    Ok(match outcome {
        RelayEnrollment::Enrolled { id } => {
            eprintln!("vk-hub: {peer}: enrolled relay {id}");
            hub.touch();
            json(StatusCode::OK, &gitlab::EnrollResponse { relay_id: id })
        }
        RelayEnrollment::Reenrolled { id } => {
            eprintln!("vk-hub: {peer}: relay {id} enrolled again with its pinned key");
            json(StatusCode::OK, &gitlab::EnrollResponse { relay_id: id })
        }
        RelayEnrollment::BadToken => error(
            StatusCode::FORBIDDEN,
            "the enrollment token is unknown, used, expired, or not issued for a GitLab relay",
        ),
    })
}

/// What a peer downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Download {
    /// The `vk` binary an update names.
    Release,
    /// The tools definition a tools build names.
    Tools,
    /// The `vk-registry` binary a registry's update names.
    RegistryRelease,
    /// The `vk-gitlab` binary a relay's update names.
    RelayRelease,
}

impl Download {
    fn prefix(self) -> &'static str {
        match self {
            Download::Release => RELEASE_PATH,
            Download::Tools => TOOLS_PATH,
            Download::RegistryRelease => registry::RELEASE_PATH,
            Download::RelayRelease => gitlab::RELEASE_PATH,
        }
    }

    fn what(self) -> &'static str {
        match self {
            Download::Release | Download::RegistryRelease | Download::RelayRelease => "release",
            Download::Tools => "tools definition",
        }
    }

    /// The downloader's ID header and peer kind.
    fn peer(self) -> (&'static str, &'static str) {
        match self {
            Download::Release | Download::Tools => (vk_hub_proto::NODE_HEADER, "node"),
            Download::RegistryRelease => (registry::REGISTRY_HEADER, "registry"),
            Download::RelayRelease => (vk_hub_proto::client::RELAY_HEADER, "relay"),
        }
    }

    fn message(
        self,
        node_id: &str,
        digest: &[u8; SHA256_LEN],
        at: u64,
        channel: vk_hub_proto::Channel<'_>,
    ) -> Vec<u8> {
        match self {
            Download::Release | Download::RegistryRelease | Download::RelayRelease => {
                vk_hub_proto::download_message(node_id, digest, at, channel)
            }
            Download::Tools => vk_hub_proto::tools_download_message(node_id, digest, at, channel),
        }
    }
}

/// `GET /v1/releases/<sha256>`: a release's binary, to a node that proves it is one — by a
/// signature over [`vk_hub_proto::download_message`] with its pinned key, bound to this
/// connection — and has an update to that release still to finish. Nothing else may fetch a
/// release: the hub is not a download site, and a node learns of a release only from the
/// command that names it. `GET /v1/tools/<sha256>` serves a tools definition the same way,
/// signed over [`vk_hub_proto::tools_download_message`], to a node with a tools build of it
/// still to finish. A registry's and a relay's releases are served the same way, from their
/// own paths, to one with an update to it still to finish. A single `Range` span starting at
/// a byte returns 206 with that span so an interrupted download can resume. The file is named
/// by its sha256 and never changes, so there is no validator for `If-Range`.
async fn download(
    req: &Request<Incoming>,
    hub: &Hub,
    peer: SocketAddr,
    exported: Exported,
    state: &ConnState,
    kind: Download,
) -> Result<Response<Body>> {
    let what = kind.what();
    let sha256 = req
        .uri()
        .path()
        .strip_prefix(kind.prefix())
        .unwrap_or_default()
        .to_string();
    let Some(digest) = vk_hub_proto::valid_sha256(&sha256)
        .then(|| from_hex_lower::<SHA256_LEN>(&sha256))
        .flatten()
    else {
        return Ok(error(StatusCode::NOT_FOUND, &format!("no such {what}")));
    };
    let header = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok());
    let (id_header, noun) = kind.peer();
    let (Some(node_id), Some(at), Some(signature)) = (
        header(id_header).filter(|id| vk_hub_proto::valid_id(id)),
        header(vk_hub_proto::TIME_HEADER).and_then(|t| t.parse::<u64>().ok()),
        header(vk_hub_proto::SIGNATURE_HEADER).and_then(from_hex_lower::<SIGNATURE_LEN>),
    ) else {
        return Ok(error(
            StatusCode::UNAUTHORIZED,
            &format!("a {what} is downloaded by a {noun}, signing for it"),
        ));
    };
    let node_id = node_id.to_string();
    let now = crate::now_secs();
    if now.abs_diff(at) > vk_hub_proto::DOWNLOAD_SKEW_SECS {
        return Ok(error(
            StatusCode::UNAUTHORIZED,
            "the signed time is too far from the hub's clock",
        ));
    }
    let db = hub.db.clone();
    let (id, sha) = (node_id.clone(), sha256.clone());
    // The node, whether it has a command under way that this download is for, and the size
    // the file is recorded at.
    let (pinned, wanted, size) = tokio::task::spawn_blocking(move || match kind {
        Download::Release => anyhow::Ok((
            db.node(&id)?.map(|r| r.public_key),
            db.updating_to(&id, &sha, now)?,
            db.release(&sha)?
                .filter(|r| r.is(crate::store::Program::Vk))
                .map(|r| r.size),
        )),
        Download::Tools => anyhow::Ok((
            db.node(&id)?.map(|r| r.public_key),
            db.building_tools(&id, &sha, now)?,
            db.tools(&sha)?.map(|t| t.size),
        )),
        Download::RegistryRelease => anyhow::Ok((
            db.registry(&id)?.map(|r| r.public_key),
            db.registry_updating_to(&id, &sha, now)?,
            db.release(&sha)?
                .filter(|r| r.is(crate::store::Program::Registry))
                .map(|r| r.size),
        )),
        Download::RelayRelease => anyhow::Ok((
            db.relay(&id)?.map(|r| r.public_key),
            db.relay_updating_to(&id, &sha, now)?,
            db.release(&sha)?
                .filter(|r| r.is(crate::store::Program::Gitlab))
                .map(|r| r.size),
        )),
    })
    .await
    .context("looking a download up")??;
    let Some(pinned) = pinned else {
        return Ok(error(StatusCode::FORBIDDEN, &format!("no such {noun}")));
    };
    let Some(public_key) = from_hex_lower::<PUBLIC_KEY_LEN>(&pinned) else {
        anyhow::bail!("{noun} {node_id} has a corrupt pinned key");
    };
    let channel = match &exported {
        Some(exported) => vk_hub_proto::Channel::Tls(exported),
        None => vk_hub_proto::Channel::Plaintext,
    };
    let message = kind.message(&node_id, &digest, at, channel);
    if !crate::verify(&public_key, &message, &signature) {
        return Ok(error(
            StatusCode::FORBIDDEN,
            &format!(
                "the signature does not match the {noun}'s pinned key; a proxy terminating TLS \
                 in front of the hub breaks its binding to the connection: pass TLS through"
            ),
        ));
    }
    let (Some(recorded), true) = (size, wanted) else {
        return Ok(error(
            StatusCode::FORBIDDEN,
            match kind {
                Download::Release => "this node has no update to that release under way",
                Download::Tools => "this node has no tools build of that definition under way",
                Download::RegistryRelease => {
                    "this registry has no update to that release under way"
                }
                Download::RelayRelease => "this relay has no update to that release under way",
            },
        ));
    };
    let path = match kind {
        Download::Release | Download::RegistryRelease | Download::RelayRelease => {
            crate::releases::path(hub.releases_dir()?, &sha256)
        }
        Download::Tools => crate::tools::path(hub.tools_dir()?, &sha256),
    };
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "vk-hub: {what} {sha256} is recorded but {} is missing",
                path.display()
            );
            return Ok(error(
                StatusCode::NOT_FOUND,
                &format!("the {what}'s file is missing"),
            ));
        }
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let size = file
        .metadata()
        .await
        .with_context(|| format!("reading {}", path.display()))?
        .len();
    if size != recorded {
        eprintln!(
            "vk-hub: {what} {sha256} is recorded as {recorded} bytes but {} holds {size}",
            path.display()
        );
        return Ok(error(
            StatusCode::NOT_FOUND,
            &format!("the {what}'s file is the wrong size"),
        ));
    }
    let range = match byte_range(req.headers().get(header::RANGE), size) {
        ByteRange::Whole => None,
        ByteRange::Part(start, end) => Some((start, end)),
        ByteRange::Unsatisfiable => {
            let mut resp = error(
                StatusCode::RANGE_NOT_SATISFIABLE,
                &format!("the range asked is past the {what}'s end"),
            );
            resp.headers_mut().insert(
                header::CONTENT_RANGE,
                header::HeaderValue::from_str(&format!("bytes */{size}"))
                    .context("building a Content-Range")?,
            );
            return Ok(resp);
        }
    };
    let len = match range {
        Some((start, end)) => {
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .with_context(|| format!("seeking in {}", path.display()))?;
            end - start + 1
        }
        None => size,
    };
    let Ok(slot) = hub.downloads.clone().try_acquire_owned() else {
        hub.own.counters.refused(crate::health::Pool::Downloads);
        return Ok(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many downloads at once; retry",
        ));
    };
    state.downloading.store(true, Ordering::Relaxed);
    // Authenticated: the connection no longer counts against the ones that are not.
    drop(
        state
            .permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(),
    );
    let file = file.take(len);
    eprintln!(
        "vk-hub: {peer}: {noun} {node_id} is downloading {what} {}{}",
        crate::store::short(&sha256),
        match range {
            Some((start, end)) => format!(", bytes {start}-{end}"),
            None => String::new(),
        }
    );
    // The slot goes with the body, which hyper drops once it is sent or the peer is gone.
    let chunks = futures::stream::try_unfold((file, slot), |(mut file, slot)| async move {
        let mut buf = vec![0u8; 256 * 1024];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some((
            hyper::body::Frame::data(Bytes::from(buf)),
            (file, slot),
        )))
    });
    let mut resp = Response::new(StreamBody::new(chunks).boxed());
    if range.is_some() {
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(
        header::ACCEPT_RANGES,
        header::HeaderValue::from_static("bytes"),
    );
    h.insert(header::CONTENT_LENGTH, header::HeaderValue::from(len));
    if let Some((start, end)) = range {
        h.insert(
            header::CONTENT_RANGE,
            header::HeaderValue::from_str(&format!("bytes {start}-{end}/{size}"))
                .context("building a Content-Range")?,
        );
    }
    // One download per connection: what [`DOWNLOAD_TIMEOUT`] bounds is this one.
    h.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    Ok(resp)
}

/// What a download's `Range` header asks of a file.
#[derive(Debug, PartialEq, Eq)]
enum ByteRange {
    /// The whole file: no `Range`, or one this does not serve, which RFC 9110 lets a server
    /// ignore.
    Whole,
    /// Inclusive start and end for `bytes=<start>-[<end>]`; the end is clamped to the file's.
    /// A resumed download requests `bytes=<start>-`.
    Part(u64, u64),
    /// A start at or past the file's end.
    Unsatisfiable,
}

/// Parse `value` as a [`ByteRange`] for a file of `size` bytes. Only one range starting at a
/// byte is served; suffix ranges and lists get the whole file.
fn byte_range(value: Option<&header::HeaderValue>, size: u64) -> ByteRange {
    // Range units are case-insensitive (RFC 9110 §14.1).
    let Some(spec) = value
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|v| v.split_at_checked(6))
        .filter(|(unit, _)| unit.eq_ignore_ascii_case("bytes="))
        .map(|(_, spec)| spec)
    else {
        return ByteRange::Whole;
    };
    let Some((first, last)) = spec.trim().split_once('-') else {
        return ByteRange::Whole;
    };
    let number = |s: &str| {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if digits { s.parse::<u64>().ok() } else { None }
    };
    let (first, last) = (first.trim(), last.trim());
    let Some(start) = number(first) else {
        return ByteRange::Whole;
    };
    let end = if last.is_empty() {
        u64::MAX
    } else {
        match number(last) {
            Some(end) if end >= start => end,
            _ => return ByteRange::Whole,
        }
    };
    if start >= size {
        ByteRange::Unsatisfiable
    } else {
        ByteRange::Part(start, end.min(size - 1))
    }
}

/// `GET /v1/node`, a registry's `GET /v1/registry/session` or a relay's
/// `GET /v1/gitlab/session`: answer the WebSocket
/// handshake and run the `kind` of session on the upgraded connection, or 503 with every
/// handshake permit taken.
fn upgrade(
    mut req: Request<Incoming>,
    hub: Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    kind: PeerKind,
) -> Response<Body> {
    let headers = req.headers();
    let has = |name: header::HeaderName, token: &str| {
        headers.get_all(name).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    if !has(header::UPGRADE, "websocket") || !has(header::CONNECTION, "upgrade") {
        return error(
            StatusCode::UPGRADE_REQUIRED,
            "a WebSocket upgrade is required",
        );
    }
    if headers
        .get(header::SEC_WEBSOCKET_VERSION)
        .is_none_or(|v| v != "13")
    {
        return error(
            StatusCode::BAD_REQUEST,
            "only WebSocket version 13 is spoken",
        );
    }
    let Some(key) = headers.get(header::SEC_WEBSOCKET_KEY) else {
        return error(StatusCode::BAD_REQUEST, "no Sec-WebSocket-Key");
    };
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    // Taken before the 101, which frees the connection's permit: an unauthenticated peer
    // holds one of these instead, until the node is welcomed or turned away, each step
    // bounded.
    let Ok(permit) = hub.handshakes.clone().try_acquire_owned() else {
        hub.own.counters.refused(crate::health::Pool::Handshakes);
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many handshakes in progress",
        );
    };
    run_session(&mut req, hub, peer, exported, kind, permit, None);
    let mut resp = Response::new(full(Bytes::new()));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert(
        header::UPGRADE,
        header::HeaderValue::from_static("websocket"),
    );
    h.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("Upgrade"),
    );
    match header::HeaderValue::from_str(&accept) {
        Ok(v) => {
            h.insert(header::SEC_WEBSOCKET_ACCEPT, v);
            resp
        }
        // Base64 of a digest, so always a valid header value; answered rather than
        // unwrapped all the same.
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

/// A relay's `CONNECT` of its session on its HTTP/2 connection, a WebSocket over the extended
/// CONNECT (RFC 8441): answered 200, and the session run on the stream it opened as on an
/// HTTP/1.1 upgrade's. It takes a handshake permit as an upgrade does, and the connection,
/// which carries one session.
fn connect_session(
    mut req: Request<Incoming>,
    hub: &Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    relay: &RelayConn,
) -> Response<Body> {
    let websocket = req
        .extensions()
        .get::<hyper::ext::Protocol>()
        .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"));
    if !websocket {
        return error(StatusCode::BAD_REQUEST, "a session is a WebSocket CONNECT");
    }
    if req
        .headers()
        .get(header::SEC_WEBSOCKET_VERSION)
        .is_none_or(|v| v != "13")
    {
        return error(
            StatusCode::BAD_REQUEST,
            "only WebSocket version 13 is spoken",
        );
    }
    let Ok(permit) = hub.handshakes.clone().try_acquire_owned() else {
        hub.own.counters.refused(crate::health::Pool::Handshakes);
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many handshakes in progress",
        );
    };
    if !relay.open() {
        return forbidden("a connection carries one session");
    }
    run_session(
        &mut req,
        hub.clone(),
        peer,
        exported,
        PeerKind::Relay,
        permit,
        Some(relay.clone()),
    );
    let mut resp = Response::new(full(Bytes::new()));
    *resp.status_mut() = StatusCode::OK;
    resp
}

/// Once `req`'s upgrade is under way, run the `kind` of session on it. `relay` is the HTTP/2
/// connection the session's stream belongs to, ended with the session.
fn run_session(
    req: &mut Request<Incoming>,
    hub: Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    kind: PeerKind,
    permit: tokio::sync::OwnedSemaphorePermit,
    relay: Option<RelayConn>,
) {
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let ends = EndsConn(relay);
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(e) => {
                eprintln!("vk-hub: {peer}: WebSocket upgrade failed: {e}");
                return;
            }
        };
        let config = WebSocketConfig::default()
            .max_message_size(Some(vk_hub_proto::MAX_MESSAGE))
            .max_frame_size(Some(vk_hub_proto::MAX_MESSAGE));
        let ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        match kind {
            PeerKind::Node => crate::session::run(ws, hub, peer, exported, permit).await,
            PeerKind::Registry => crate::registries::run(ws, hub, peer, exported, permit).await,
            PeerKind::Relay => {
                crate::relays::run(ws, hub, peer, exported, permit, ends.0.clone()).await
            }
        }
    });
}

fn json<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<Body> {
    // The protocol's own types, which always serialize; an empty body would be the only
    // outcome of a failure, and the status still says what happened.
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut resp = Response::new(full(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    resp
}

fn error(status: StatusCode, message: &str) -> Response<Body> {
    json(
        status,
        &ErrorBody {
            error: message.to_string(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_from_a_byte_is_served_and_any_other_is_not() {
        let range = |v: &str| byte_range(Some(&header::HeaderValue::from_str(v).unwrap()), 100);
        assert_eq!(byte_range(None, 100), ByteRange::Whole);
        assert_eq!(range("bytes=10-"), ByteRange::Part(10, 99));
        assert_eq!(range("bytes=0-"), ByteRange::Part(0, 99));
        assert_eq!(range("Bytes=10-"), ByteRange::Part(10, 99));
        assert_eq!(range("bytes=10-19"), ByteRange::Part(10, 19));
        assert_eq!(range("bytes=10-500"), ByteRange::Part(10, 99));
        assert_eq!(range("bytes=99-"), ByteRange::Part(99, 99));
        assert_eq!(range("bytes=100-"), ByteRange::Unsatisfiable);
        assert_eq!(range("bytes=1000-2000"), ByteRange::Unsatisfiable);
        // Served whole: a suffix, a list, an end before the start, not bytes, not numbers.
        for v in [
            "bytes=-10",
            "bytes=0-9,20-29",
            "bytes=20-10",
            "items=10-",
            "bytes=x-",
            "bytes=+1-",
            "bytes=99999999999999999999-",
            "bytes=10",
        ] {
            assert_eq!(range(v), ByteRange::Whole, "{v}");
        }
        assert_eq!(
            byte_range(Some(&header::HeaderValue::from_static("bytes=0-")), 0),
            ByteRange::Unsatisfiable
        );
    }

    /// A request reaching a draining relay connection gets HTTP 503 so the relay can reconnect.
    #[tokio::test]
    async fn an_ended_relay_connection_serves_nothing_new() {
        let hub = Arc::new(Hub::new(Arc::new(Db::open_memory().unwrap()), None));
        let relay = RelayConn::new(Arc::new(Mutex::new(None)));
        relay.end();
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let service = service_fn(move |req| {
            let (hub, relay) = (hub.clone(), relay.clone());
            async move { Ok::<_, Infallible>(relay_request(req, &hub, peer, None, &relay).await) }
        });
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(server), service));
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(conn);
        let req = Request::post("/v1/capacity")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
