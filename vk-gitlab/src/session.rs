//! The relay's session with its hub: dial the relay's HTTP/2 connection, open
//! `/v1/gitlab/session` on it, the handshake every peer shares, then its inventory, heartbeats
//! and reports one way and its GitLab server's status and notices the other, until the
//! connection is lost — and dial again, backing off, unless the hub refused the relay for good.
//! While the session is up, the hub client sends its requests on the same connection
//! ([`Link`]). A hub that cannot carry that connection is handled as one to upgrade.
//!
//! A relay whose `[hub] allow` lists `update` takes the hub's commands to update it
//! ([`crate::update`]): in a session at version
//! [`UPDATES`](vk_hub_proto::gitlab::UPDATES), the session answers each and repeats an answer
//! until the hub has stored it. It reports the update's progress, and confirms a release on
//! trial once it is in session, whatever the version.
//!
//! [`Status`] is what the poll loop and the session share: the server's status the hub last
//! sent, which the loop waits on before it asks GitLab for a job, and what each runner is
//! doing, which the session reports. The status outlives a lost session: a relay whose server
//! is approved goes on polling while it redials, and one the hub never approved, or no longer
//! knows, does not poll at all. A runner asks the hub for jobs only once an inventory the
//! session sent lists it verified: the hub refuses the others'.
//!
//! The opening inventory describes the relay host. Periodic heartbeats report its usage
//! counters for the hub's charts.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use futures::StreamExt;
use tokio::sync::{Notify, watch};
use tokio_tungstenite::tungstenite::Message;
use vk_hub_proto::RefusalCode;
use vk_hub_proto::gitlab::{
    Heartbeat, HubRelayMsg, Inventory, RelayMsg, Report, Runner, RunnerLoad, RunnerReport,
    RunnerSource, RunnerState, Server, ServerState, ServerStatus,
};
use vk_peer::session::{Outdated, Permanent, RelayConnection, Superseded, Ws};

use crate::config::{Config, RunnerConfig};
use crate::hub::Link;
use crate::relay::Relay;
use crate::update::Updater;

/// How long each step of a connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Redial delays: from the first to the longest, doubled in between.
const BACKOFF: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

/// A session that lasted this long starts the backoff over.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// How long a change to the report waits for more to send them in one heartbeat.
const COALESCE: Duration = Duration::from_millis(250);

/// The names of the runners `inventory` lists verified.
fn verified(inventory: &Inventory) -> Vec<String> {
    inventory
        .runners
        .iter()
        .filter(|r| r.verified)
        .map(|r| r.name.clone())
        .collect()
}

/// The hub refused the session for its protocol version: the relay redials at the longest
/// backoff, for a hub that may be upgraded meanwhile.
#[derive(Debug)]
pub struct VersionRefused(pub String);

impl std::fmt::Display for VersionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for VersionRefused {}

/// One runner as the relay reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerStatus {
    /// Its name, placement and limit, from the config.
    pub runner: Runner,
    pub state: RunnerState,
    pub message: Option<String>,
    /// Job requests to GitLab outstanding, and jobs held.
    pub requests: u32,
    pub jobs: u32,
    pub request_admissions: Vec<String>,
    pub job_admissions: Vec<String>,
    pub pending_job_admissions: Vec<String>,
    /// When GitLab last answered it, and with what status.
    pub last_answer: Option<(u64, u16)>,
}

impl RunnerStatus {
    /// Runner `r` as it starts, its server's status not known yet.
    pub fn new(r: &RunnerConfig) -> Self {
        RunnerStatus {
            runner: Runner {
                name: r.name.clone(),
                runner_id: r.hub.as_ref().map(|h| h.runner_id),
                placement: r.runner_placement(),
                limit: (r.limit > 0).then(|| u32::try_from(r.limit).unwrap_or(u32::MAX)),
                request_concurrency: u32::try_from(r.request_concurrency()).unwrap_or(u32::MAX),
                verified: false,
                source: if r.hub.is_some() {
                    RunnerSource::Hub
                } else {
                    RunnerSource::Config
                },
                command: r.hub.as_ref().map(|h| h.command.clone()),
            },
            state: RunnerState::ServerPending,
            message: None,
            requests: 0,
            jobs: 0,
            request_admissions: vec![],
            job_admissions: vec![],
            pending_job_admissions: vec![],
            last_answer: None,
        }
    }
}

/// What the poll loop and the session share.
pub struct Status {
    /// What `vk-gitlab` is, but its runners.
    inventory: Inventory,
    server: watch::Sender<Option<ServerStatus>>,
    runners: Mutex<Vec<RunnerStatus>>,
    /// The digest of the GitLab server's key, once a runner reached it over TLS.
    spki: Mutex<Option<String>>,
    /// Woken when the inventory or the report may have changed.
    changed: Notify,
    /// The runners verified in the inventory a session last sent the hub.
    told_verified: watch::Sender<Vec<String>>,
    /// The state directory selects the disk reported in host usage.
    state_dir: Option<PathBuf>,
    /// How long a change waits for more: [`COALESCE`], unless a test set it.
    coalesce: Mutex<Duration>,
}

impl std::fmt::Debug for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Status")
            .field("server", &*self.server.borrow())
            .finish_non_exhaustive()
    }
}

impl Status {
    /// The status of the relay `cfg` configures, its server's not known yet.
    pub fn new(cfg: &Config, system_id: &str, hostname: &str) -> Arc<Self> {
        let runners = cfg.runners.iter().map(RunnerStatus::new).collect();
        Arc::new(Self {
            inventory: Inventory {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                hostname: hostname.to_owned(),
                system_id: system_id.to_owned(),
                concurrent: u32::try_from(cfg.concurrent).unwrap_or(u32::MAX),
                server: Server {
                    // Without credentials, query or fragment, which the config refuses.
                    url: cfg.gitlab_url().trim_end_matches('/').to_owned(),
                    spki_sha256: None,
                    version: None,
                },
                runners: Vec::new(),
                allow: cfg.hub.allow.clone(),
                // Checked when the config was read.
                requires_signed: cfg.hub.release_policy().is_ok_and(|p| p.required()),
                host: None,
                state_device: None,
            },
            server: watch::channel(None).0,
            runners: Mutex::new(runners),
            spki: Mutex::new(None),
            changed: Notify::new(),
            told_verified: watch::channel(Vec::new()).0,
            state_dir: cfg.state_dir.clone(),
            coalesce: Mutex::new(COALESCE),
        })
    }

    /// Tests extend the coalescing window to distinguish immediate sends from batched ones
    /// without timing either.
    #[doc(hidden)]
    pub fn set_coalesce(&self, window: Duration) {
        *self.coalesce.lock().unwrap_or_else(|p| p.into_inner()) = window;
    }

    fn coalesce(&self) -> Duration {
        *self.coalesce.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Have the session send what changed: the report, an update's progress, acks.
    pub fn touch(&self) {
        self.changed.notify_one();
    }

    /// The status the hub last sent of the relay's server.
    pub fn server(&self) -> Option<ServerStatus> {
        self.server.borrow().clone()
    }

    /// Whether the relay may poll its server.
    pub fn approved(&self) -> bool {
        self.server
            .borrow()
            .as_ref()
            .is_some_and(|s| s.state.approved())
    }

    /// Record the server's status the hub sent, or forget it.
    pub fn set_server(&self, status: Option<ServerStatus>) {
        self.server.send_if_modified(|s| {
            let changed = *s != status;
            *s = status;
            changed
        });
    }

    /// Wait until the server is approved.
    pub async fn wait_approved(&self) {
        let mut rx = self.server.subscribe();
        // Only an error once the sender, which `self` holds, is gone.
        let _ = rx
            .wait_for(|s| s.as_ref().is_some_and(|s| s.state.approved()))
            .await;
    }

    /// Record that a session sent the hub `inventory`; public for a test standing in for the
    /// session.
    pub fn sent(&self, inventory: &Inventory) {
        let verified = verified(inventory);
        self.told_verified.send_if_modified(|v| {
            let changed = *v != verified;
            *v = verified;
            changed
        });
    }

    /// Wait until an inventory a session sent the hub lists runner `name` verified.
    pub async fn wait_told_verified(&self, name: &str) {
        let mut rx = self.told_verified.subscribe();
        // Only an error once the sender, which `self` holds, is gone.
        let _ = rx.wait_for(|v| v.iter().any(|n| n == name)).await;
    }

    /// Whether an inventory a session sent the hub lists runner `name` verified.
    pub fn told_verified(&self, name: &str) -> bool {
        self.told_verified.borrow().iter().any(|n| n == name)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<RunnerStatus>> {
        self.runners.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change runner `name`'s status with `f`. GitLab's last answer alone waits for the next
    /// periodic heartbeat; any other change is sent at once.
    pub fn runner(&self, name: &str, f: impl FnOnce(&mut RunnerStatus)) {
        let mut runners = self.lock();
        if let Some(r) = runners.iter_mut().find(|r| r.runner.name == name) {
            let before = r.clone();
            f(r);
            let mut after = r.clone();
            after.last_answer = before.last_answer;
            if before != after {
                self.changed.notify_one();
            }
        }
    }

    /// List a runner added at run time, and send the inventory.
    pub fn add_runner(&self, runner: RunnerStatus) {
        self.lock().push(runner);
        self.changed.notify_one();
    }

    /// Stop listing runner `name`, and send the inventory.
    pub fn remove_runner(&self, name: &str) {
        self.lock().retain(|r| r.runner.name != name);
        self.changed.notify_one();
    }

    /// The GitLab runner IDs of the runners listed.
    pub fn runner_ids(&self) -> Vec<u64> {
        self.lock()
            .iter()
            .filter_map(|r| r.runner.runner_id)
            .collect()
    }

    /// Runner `name`'s status.
    pub fn runner_status(&self, name: &str) -> Option<RunnerStatus> {
        self.lock().iter().find(|r| r.runner.name == name).cloned()
    }

    /// The digest of the GitLab server's key, once a runner reached it over TLS.
    pub fn set_spki(&self, spki: Option<String>) {
        if spki.is_none() {
            return;
        }
        let mut slot = self.spki.lock().unwrap_or_else(|e| e.into_inner());
        if *slot != spki {
            *slot = spki;
            self.changed.notify_one();
        }
    }

    /// What the relay is, now.
    pub fn inventory(&self) -> Inventory {
        let mut inventory = self.inventory.clone();
        inventory.server.spki_sha256 = self.spki.lock().unwrap_or_else(|e| e.into_inner()).clone();
        inventory.runners = self.lock().iter().map(|r| r.runner.clone()).collect();
        inventory
    }

    /// What each runner is doing; the update is the session's to add.
    pub fn report(&self) -> Report {
        Report {
            runners: self
                .lock()
                .iter()
                .map(|r| RunnerReport {
                    name: r.runner.name.clone(),
                    state: r.state,
                    message: r.message.clone(),
                })
                .collect(),
            update: None,
        }
    }

    /// Each runner's load.
    pub fn heartbeat(&self) -> Heartbeat {
        Heartbeat {
            runners: self
                .lock()
                .iter()
                .map(|r| RunnerLoad {
                    name: r.runner.name.clone(),
                    requests: r.requests,
                    jobs: r.jobs.saturating_add(
                        u32::try_from(
                            r.pending_job_admissions
                                .iter()
                                .filter(|id| !r.job_admissions.contains(id))
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    ),
                    request_admissions: r.request_admissions.clone(),
                    job_admissions: {
                        let mut ids = r.job_admissions.clone();
                        for id in &r.pending_job_admissions {
                            if !ids.contains(id) {
                                ids.push(id.clone());
                            }
                        }
                        ids
                    },
                    last_answer_at: r.last_answer.map(|(at, _)| at),
                    last_status: r.last_answer.map(|(_, status)| status),
                })
                .collect(),
            ..Heartbeat::default()
        }
    }
}

/// Keep a session with the hub for as long as `run` runs, sharing its connection on `link`.
pub async fn hold(relay: Arc<Relay>, status: Arc<Status>, updater: Arc<Updater>, link: Arc<Link>) {
    let mut incarnation = [0u8; vk_hub_proto::ID_BYTES];
    if let Err(e) = vk_peer::fill_random(&mut incarnation) {
        log::error!(error = format!("{e:#}").as_str(); "No session with the hub");
        return;
    }
    let incarnation = vk_hub_proto::to_hex(&incarnation);
    let mut backoff = BACKOFF.0;
    loop {
        let started = tokio::time::Instant::now();
        match run(&relay, &status, &updater, &link, &incarnation).await {
            Ok(()) => {}
            Err(e) if e.is::<Permanent>() => {
                // The hub no longer knows this relay: its jobs would be refused.
                status.set_server(None);
                log::error!(error = format!("{e:#}").as_str(); "The hub refused this relay; no longer taking jobs from GitLab");
                return;
            }
            Err(e) if e.is::<VersionRefused>() || e.is::<Outdated>() => {
                // An older hub, whose jobs would be refused: none taken until it is upgraded.
                status.set_server(None);
                log::error!(error = format!("{e:#}").as_str(); "The hub must be upgraded to serve this relay; dialing again later");
                tokio::time::sleep(vk_peer::jittered(BACKOFF.1)).await;
                continue;
            }
            Err(e) => {
                log::warn!(error = format!("{e:#}").as_str(); "Session with the hub lost; dialing again")
            }
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF.0;
        }
        tokio::time::sleep(vk_peer::jittered(backoff)).await;
        backoff = (backoff * 2).min(BACKOFF.1);
    }
}

/// A refusal from the hub as an error: [`Permanent`] when its code says so, and
/// [`VersionRefused`] for a hub that speaks no relay protocol this relay does.
fn refusal(code: RefusalCode, reason: &str) -> anyhow::Error {
    if code == RefusalCode::Version {
        return anyhow::Error::new(VersionRefused(format!(
            "the hub refused the session: {} — the hub does not speak relay protocol {}: \
             upgrade vk-hub",
            vk_hub_proto::display_safe(reason),
            vk_hub_proto::gitlab::RELAY_PROTOCOL.min
        )));
    }
    let mut message = format!(
        "the hub refused the session: {}",
        vk_hub_proto::display_safe(reason)
    );
    if matches!(code, RefusalCode::NotEnrolled | RefusalCode::Revoked) {
        message.push_str(
            " — the hub does not know this relay any more: drain it, then `vk-gitlab leave` and \
             enroll it again with `vk-gitlab join`",
        );
    }
    if code.is_permanent() {
        anyhow::Error::new(Permanent(message))
    } else if code == RefusalCode::Superseded {
        anyhow::Error::new(Superseded(message))
    } else {
        anyhow!(message)
    }
}

/// Host hardware and state disk for this session.
struct HostReport {
    host: vk_hub_proto::Host,
    /// The state directory's device; `None` on tmpfs or when unreadable.
    device: Option<(u32, u32)>,
}

impl HostReport {
    fn read(state_dir: Option<&std::path::Path>) -> Self {
        Self {
            host: vk_peer::host::host(),
            device: state_dir.and_then(vk_peer::host::device),
        }
    }

    fn inventory(&self, inventory: Inventory) -> Inventory {
        Inventory {
            host: Some(self.host.clone()),
            state_device: self.device.map(|(major, minor)| format!("{major}:{minor}")),
            ..inventory
        }
    }

    /// Sample only on periodic heartbeats so runner updates do not shorten rate intervals.
    fn heartbeat(&self, heartbeat: Heartbeat) -> Heartbeat {
        let disks: BTreeSet<(u32, u32)> = self.device.into_iter().collect();
        Heartbeat {
            mem_available_mib: vk_peer::host::mem_available_mib(),
            usage: vk_peer::host::usage(&disks),
            ..heartbeat
        }
    }
}

/// What each runner is doing, and the update.
fn report(status: &Status, updater: &Updater) -> Report {
    Report {
        update: updater.progress(),
        ..status.report()
    }
}

/// One session, from dial to its end.
async fn run(
    relay: &Relay,
    status: &Status,
    updater: &Arc<Updater>,
    link: &Link,
    incarnation: &str,
) -> Result<()> {
    let hub = &relay.enrollment.hub;
    let RelayConnection {
        mut ws,
        sender,
        exported,
        authority,
    } = tokio::time::timeout(
        CONNECT_TIMEOUT,
        vk_peer::session::connect_relay(
            hub,
            &relay.tls,
            &crate::hub::http2_builder(),
            vk_hub_proto::gitlab::SESSION_PATH,
        ),
    )
    .await
    .map_err(|_| anyhow!("connecting to {hub} timed out"))??;
    let hello = vk_peer::session::Hello {
        versions: vk_hub_proto::gitlab::RELAY_PROTOCOL,
        id: &relay.enrollment.relay_id,
        identity: &relay.identity,
        incarnation,
        version: env!("CARGO_PKG_VERSION"),
    };
    let (heartbeat_secs, version) =
        vk_peer::session::handshake(&mut ws, &hello, exported.as_ref(), CONNECT_TIMEOUT, refusal)
            .await?;
    // A hub from before updates could not read an ack.
    let updates = version >= vk_hub_proto::gitlab::UPDATES;
    // The connection is the relay's from the welcome on: its requests go on it until the
    // session ends.
    let scheme = if exported.is_some() { "https" } else { "http" };
    let _up = link.up(sender, format!("{scheme}://{authority}"));
    log::info!(hub = hub.as_str(), relay = relay.enrollment.relay_id.as_str(); "In session with the hub");
    // In session with the hub: an update on trial has passed.
    let confirming = updater.clone();
    tokio::task::spawn_blocking(move || confirming.confirm())
        .await
        .map_err(|e| anyhow!("confirming the update: {e}"))?;
    let beat = Duration::from_secs(u64::from(heartbeat_secs.clamp(1, 300)));
    let quiet = beat * 3;
    let host = HostReport::read(status.state_dir.as_deref());
    let inventory = || host.inventory(status.inventory());
    let mut sent_inventory = inventory();
    send(&mut ws, &RelayMsg::Inventory(sent_inventory.clone()), beat).await?;
    status.sent(&sent_inventory);
    let mut sent_report = report(status, updater);
    send(&mut ws, &RelayMsg::Report(sent_report.clone()), beat).await?;
    if updates {
        for ack in updater.unrecorded() {
            send(&mut ws, &RelayMsg::Ack(ack), beat).await?;
        }
    }
    let mut heartbeat = tokio::time::interval(beat);
    let mut deadline = tokio::time::Instant::now() + quiet;
    // When the changes noticed since the last flush go out.
    let mut flush: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                let heartbeat = host.heartbeat(status.heartbeat());
                send(&mut ws, &RelayMsg::Heartbeat(heartbeat), beat).await?;
            }
            () = status.changed.notified() => {
                // Coalesce bursts of job and runner updates into one heartbeat; a runner
                // newly verified waits for none, its job requests waiting on it.
                let now = tokio::time::Instant::now();
                let verified = verified(&inventory());
                let at = if verified.iter().any(|n| !status.told_verified(n)) {
                    now
                } else {
                    now + status.coalesce()
                };
                flush = Some(flush.map_or(at, |f| f.min(at)));
            }
            () = tokio::time::sleep_until(flush.unwrap_or(deadline)), if flush.is_some() => {
                flush = None;
                send(&mut ws, &RelayMsg::Heartbeat(status.heartbeat()), beat).await?;
                let inventory = inventory();
                if inventory != sent_inventory {
                    send(&mut ws, &RelayMsg::Inventory(inventory.clone()), beat).await?;
                    status.sent(&inventory);
                    sent_inventory = inventory;
                }
                let report = report(status, updater);
                if report != sent_report {
                    send(&mut ws, &RelayMsg::Report(report.clone()), beat).await?;
                    sent_report = report;
                }
                if updates {
                    for ack in updater.unrecorded() {
                        send(&mut ws, &RelayMsg::Ack(ack), beat).await?;
                    }
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                bail!("nothing heard from the hub for {}s", quiet.as_secs());
            }
            frame = ws.next() => {
                let text = match frame {
                    None => bail!("the hub closed the connection"),
                    Some(Err(e)) => bail!("reading from the hub: {e}"),
                    Some(Ok(Message::Close(_))) => bail!("the hub closed the session"),
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(_)) => {
                        deadline = tokio::time::Instant::now() + quiet;
                        continue;
                    }
                };
                deadline = tokio::time::Instant::now() + quiet;
                match vk_peer::session::parse::<HubRelayMsg>(text.as_str())? {
                    HubRelayMsg::Server(server) => told(status, server),
                    HubRelayMsg::Command(command) => {
                        if !updates {
                            bail!("the hub sent a command in a session before updates");
                        }
                        if !vk_hub_proto::valid_id(&command.id) {
                            bail!("the hub sent a command with a malformed ID");
                        }
                        let ack = updater.command(command)?;
                        send(&mut ws, &RelayMsg::Ack(ack), beat).await?;
                    }
                    HubRelayMsg::Recorded(ack) => updater.recorded(&ack)?,
                    HubRelayMsg::Ticket { ticket } => {
                        if !vk_hub_proto::valid_id(&ticket) {
                            bail!("the hub sent a ticket notice with a malformed ID");
                        }
                        link.told_ticket(&ticket);
                    }
                    HubRelayMsg::Job { job, revision, output_len } => {
                        if !vk_hub_proto::valid_id(&job) {
                            bail!("the hub sent a job notice with a malformed ID");
                        }
                        link.told_job(&job, revision, output_len);
                    }
                    HubRelayMsg::Refused { code, reason } => return Err(refusal(code, &reason)),
                }
            }
        }
    }
}

/// The hub's status of the relay's server: kept, and logged when it changes.
fn told(status: &Status, server: ServerStatus) {
    if status.server().as_ref() == Some(&server) {
        return;
    }
    let url = vk_hub_proto::display_safe(&server.url);
    match server.state {
        ServerState::Approved => {
            let name = vk_hub_proto::display_safe(server.name.as_deref().unwrap_or(""));
            log::info!(gitlab = url.as_str(), name = name.as_str(); "The hub approved this GitLab server; taking its jobs");
        }
        ServerState::Pending => {
            log::warn!(gitlab = url.as_str(); "This GitLab server is waiting for approval on the hub (`vk-hub gitlabs pending`); taking no job until then");
        }
        ServerState::Rejected => {
            log::error!(gitlab = url.as_str(); "The hub rejected this GitLab server; taking no job");
        }
        ServerState::Rebound => {
            log::error!(gitlab = url.as_str(); "The hub bound this relay to another GitLab server than [gitlab] url; taking no job until it is enrolled again (`vk-gitlab join --replace`)");
        }
        ServerState::Other => {
            log::warn!(gitlab = url.as_str(); "The hub sent a server status this vk-gitlab does not know; taking no job");
        }
    }
    status.set_server(Some(server));
}

async fn send(ws: &mut Ws, msg: &RelayMsg, within: Duration) -> Result<()> {
    vk_peer::session::send(ws, msg, within).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Arc<Status> {
        let cfg = Config::parse(
            "[gitlab]\nurl = \"https://gitlab.example.com\"\n\
             [[runners]]\nname = \"ci\"\ntoken = \"glrt-x\"\n",
            std::path::Path::new("."),
        )
        .unwrap();
        Status::new(&cfg, "s_test", "host")
    }

    #[test]
    fn a_version_refusal_is_retried_and_says_to_upgrade_the_hub() {
        let e = refusal(RefusalCode::Version, "no common protocol version");
        assert!(e.is::<VersionRefused>() && !e.is::<Permanent>(), "{e:#}");
        let message = e.to_string();
        assert!(
            message.contains("relay protocol 6") && message.contains("upgrade vk-hub"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn gitlabs_last_answer_alone_waits_for_the_periodic_heartbeat() {
        let status = status();
        let notified =
            || tokio::time::timeout(Duration::from_millis(50), status.changed.notified());
        status.runner("ci", |r| r.last_answer = Some((1, 200)));
        assert!(
            notified().await.is_err(),
            "notified of the last answer alone"
        );
        status.runner("ci", |r| {
            r.last_answer = Some((2, 204));
            r.request_admissions.push("a".repeat(32));
        });
        assert!(
            notified().await.is_ok(),
            "not notified of a listed admission"
        );
    }

    #[test]
    fn heartbeat_counts_pending_jobs_once() {
        let cfg = Config::parse(
            r#"
            concurrent = 4
            [gitlab]
            url = "https://gitlab.example.com"
            [[runners]]
            name = "ci"
            token = "glrt-x"
            envelope = { mem = "1G", cpus = 1, disk = "1G" }
        "#,
            std::path::Path::new("."),
        )
        .unwrap();
        let status = Status::new(&cfg, "s_test", "host");
        status.runner("ci", |r| {
            r.requests = 1;
            r.request_admissions.push("a".repeat(32));
            r.jobs = 1;
            r.job_admissions.push("b".repeat(32));
            r.pending_job_admissions
                .extend(["b".repeat(32), "c".repeat(32)]);
        });
        let heartbeat = status.heartbeat();
        let runner = &heartbeat.runners[0];
        assert_eq!(runner.requests as usize, runner.request_admissions.len());
        assert_eq!(runner.jobs as usize, runner.job_admissions.len());
        assert_eq!(runner.jobs, 2);
    }
}
