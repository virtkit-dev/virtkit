//! `vk-hub token`, `vk-hub nodes`, `vk-hub release`, `vk-hub tools`, `vk-hub media`,
//! `vk-hub rollout`, `vk-hub workloads`, `vk-hub audit`, `vk-hub ui`, `vk-hub accounts`,
//! `vk-hub keys`, `vk-hub jobs`, `vk-hub egress`, `vk-hub subjects` (except `check`) and
//! `vk-hub local login`, `sessions` and `logout` use a Unix socket in the hub's data directory.
//!
//! Enrollment tokens admit machines to the fleet and must be issued outside the node-facing
//! network; sign-in links must be issued outside the web UI. The CLI cannot open the database:
//! redb holds it exclusively, and only the running server knows which sessions are open.
//! Like `vk-registry`'s accounts socket, this local channel is `0600` from creation
//! ([`vk_fs::bind_private`]) and accepts only the hub's uid or root via `SO_PEERCRED`.
//! Both can already read the database.
//!
//! Each connection carries one JSON request and reply. The client half-closes to end the
//! request; the server closes to end the reply. The envelope carries [`PROTOCOL_VERSION`]
//! because the CLI and running server upgrade separately.

use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::ops::{self, AccountOutcome, NodeView};
use crate::registries::RegistryView;
use crate::rollout::{DeleteRule, Rollout, RolloutAction};
use crate::server::Hub;
use crate::store::{
    AccountRow, AuditRow, JobRow, KeyPolicy, KeyRow, Medium, Program, Release, Role, TokenKind,
    Tools, UiSession,
};
use crate::target::TargetRow;
use vk_hub_proto::registry::{
    Command as RegistryCommand, DesiredState as RegistryDesired, GcPolicy,
};
use vk_hub_proto::{Acquisition, Command, DesiredState, Operation};

/// Bumped only for a change an older peer could misread.
pub const PROTOCOL_VERSION: u32 = 1;

/// Ceiling on a request: the largest, a medium's description at its bounds, is under 128 KiB.
const MAX_REQUEST: u64 = 256 * 1024;

/// Ceiling on a reply, for the client: a runaway guard, sized for a listing of a fleet far
/// past its target size. Every node's workloads, which can pass it, are sent as counts
/// instead when they would ([`ops::workloads`]).
const MAX_REPLY: u64 = 16 * 1024 * 1024;

/// What of [`MAX_REPLY`] a reply's value may take, leaving the rest to its envelope.
const MAX_REPLY_VALUE: usize = (MAX_REPLY - 64 * 1024) as usize;

/// How long either side waits on the other. Every operation is a small redb transaction, but
/// some also transfer or check files. The CLI allows longer for those replies, including
/// [`ADD_TIMEOUT`] for adding releases or tools and starting a hub update.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Allow time to copy and hash a gigabyte on a slow disk. If a release was added after
/// the CLI timed out, retrying the add returns that release.
const ADD_TIMEOUT: Duration = Duration::from_secs(600);

/// How long the CLI waits for a medium to be uploaded: past the hub's own limit on one, the
/// token's lifetime, so it hears how it ended.
const MEDIA_WAIT: Duration = Duration::from_secs(crate::media::TOKEN_TTL.as_secs() + 5 * 60);

/// How long the CLI waits for a medium to be renamed: past the hub's own limit on retagging a
/// registry, which it does for each at once.
const RENAME_WAIT: Duration = Duration::from_secs(crate::media::RETAG_TIMEOUT.as_secs() + 60);

/// How long the CLI waits for a fetch: past the hub's own limit on one, so it hears how it
/// ended. A fetch goes on when the CLI stops waiting; the next finds the release held.
const FETCH_WAIT: Duration = Duration::from_secs(35 * 60);

/// How long the CLI waits to hear which release is the latest: the hub's own limit on asking,
/// twice over, as it may be waiting on a check the pages started.
const CHECK_WAIT: Duration = Duration::from_secs(2 * crate::fetch::CHECK_TIMEOUT.as_secs() + 30);

/// Bind registry `id` to `url` and `ca_pem`, as `actor`: whether it changed.
fn bind_registry(
    hub: &Hub,
    actor: &str,
    id: &str,
    url: Option<String>,
    ca_pem: Option<String>,
) -> Result<serde_json::Value> {
    let changed = crate::registries::set_url(hub, actor, id, url.as_deref(), ca_pem.as_deref())?;
    if changed {
        eprintln!(
            "vk-hub: admin: {actor} bound registry {} to {}",
            vk_hub_proto::display_safe(id),
            url.as_deref()
                .map_or("no URL".to_string(), vk_hub_proto::display_safe)
        );
    }
    Ok(serde_json::to_value(changed)?)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum Call {
    CreateToken {
        ttl_secs: u64,
        /// What it enrolls; a node when absent, as before registries.
        #[serde(default)]
        kind: TokenKind,
        /// The enrolling registry's bound URL.
        #[serde(default)]
        url: Option<String>,
    },
    ListNodes,
    /// The hub's settings for its nodes, every layer.
    ShowSettings,
    /// Set a hub setting, or unset it with no `value`, fleet-wide or for `node` alone.
    SetSetting {
        node: Option<String>,
        key: String,
        value: Option<serde_json::Value>,
    },
    /// Every node's workloads, or one node's: by ID, or by a hostname only it has.
    Workloads {
        node: Option<String>,
    },
    RemoveNode {
        id: String,
    },
    /// `None` lifts the ceiling.
    SetCeiling {
        id: String,
        ceiling: Option<u32>,
    },
    SetAcquisition {
        id: String,
        acquisition: Acquisition,
    },
    Command {
        id: String,
        operation: Operation,
    },
    /// Update a node to a release, named by its sha256 or a prefix of it.
    UpdateNode {
        id: String,
        release: String,
        force: bool,
    },
    /// Copy the binary at `path`, which the hub's user must be able to read, into the hub.
    AddRelease {
        path: PathBuf,
        version: String,
        /// A release key's signature, base64.
        #[serde(default)]
        signature: Option<String>,
        /// `vk-registry` for a registry's release; `vk` when absent.
        #[serde(default)]
        program: Option<String>,
    },
    ListRegistries,
    ShowRegistry {
        id: String,
    },
    RemoveRegistry {
        id: String,
    },
    /// `None` gives it back to the registry's config.
    SetRegistryReadOnly {
        id: String,
        read_only: Option<bool>,
    },
    /// `None` stops scheduled gc.
    SetRegistryGc {
        id: String,
        gc: Option<GcPolicy>,
    },
    SetRegistryFlat {
        id: String,
        edit: crate::store::FlatEdit,
    },
    RegistryGc {
        id: String,
        retention_days: u64,
        grace_days: u64,
        dry_run: bool,
    },
    UpdateRegistry {
        id: String,
        release: String,
    },
    DeleteFromRegistry {
        id: String,
        what: crate::registries::Deletion,
    },
    /// `None` unbinds it.
    SetRegistryUrl {
        id: String,
        url: Option<String>,
    },
    /// [`Call::SetRegistryUrl`] with the CA the registry's certificate chains to: an operation
    /// of its own, which an older hub refuses rather than binding the URL without the CA.
    BindRegistry {
        id: String,
        url: Option<String>,
        ca_pem: Option<String>,
    },
    /// A token for a registry, for automation or a test.
    MintRegistryToken {
        id: String,
        grants: Vec<String>,
        pipeline: Option<String>,
        ttl_secs: u64,
    },
    ListNamespaces {
        id: String,
    },
    /// Add a namespace, or replace one of that name.
    PutNamespace {
        id: String,
        name: String,
        path: String,
        /// `retention_days` from an older client.
        #[serde(flatten, with = "vk_hub_proto::registry::retention_hours::opt")]
        retention_hours: Option<u64>,
        /// Absent from an older client: no alias.
        #[serde(default)]
        alias: Option<String>,
        /// Older clients omit this: preserve the replaced namespace's isolated refs so they
        /// do not fall back into `all`.
        #[serde(default)]
        isolate: Option<Vec<String>>,
        grants: Vec<String>,
    },
    RemoveNamespace {
        id: String,
        name: String,
    },
    ListEgressRules,
    /// Add an egress rule, or change one; `exists` refuses one not stored yet.
    PutEgressRule {
        change: crate::egress::rules::Change,
        #[serde(default)]
        exists: bool,
    },
    RemoveEgressRule {
        name: String,
    },
    /// The layer a job of these claims would get.
    ResolveEgress {
        claims: crate::egress::rules::Claims,
    },
    /// List configured and stored subjects.
    ListDirSubjects,
    /// Add or replace a stored subject by name.
    PutDirSubject {
        name: String,
        subject: crate::dirs::DirSubject,
        #[serde(default)]
        expect: Option<u64>,
    },
    RemoveDirSubject {
        name: String,
        #[serde(default)]
        expect: Option<u64>,
    },
    /// Explain a job's grants under the current subjects.
    ExplainDirSubjects {
        probe: crate::dir_subjects::Probe,
    },
    GetCapacityPolicy,
    /// What converting the stored policy to lanes left to review.
    GetCapacityConversion,
    SetCapacityPolicy {
        policy: crate::policy::Policy,
        expected: String,
    },
    ListGitlabs,
    /// The servers relays report that no instance has.
    PendingGitlabs,
    AddGitlab {
        name: String,
        url: String,
    },
    RemoveGitlab {
        name: String,
    },
    /// Refuse the jobs of a server relays report, without listing it as pending.
    RejectGitlab {
        url: String,
    },
    /// Forget a server's rejection.
    ForgetGitlab {
        url: String,
    },
    ListRejectedGitlabs,
    /// The projects of an instance, or of all.
    ListProjects {
        gitlab: Option<String>,
    },
    DecideProjects {
        gitlab: String,
        projects: Vec<crate::store::ProjectRef>,
        decision: crate::store::Decision,
    },
    ForgetProjects {
        gitlab: String,
        ids: Vec<u64>,
    },
    ListRelays,
    ShowRelay {
        id: String,
    },
    RemoveRelay {
        id: String,
    },
    UpdateRelay {
        id: String,
        release: String,
    },
    /// Add a runner to a relay. `token`'s `Debug` never prints it.
    AddRelayRunner {
        id: String,
        name: String,
        token: vk_hub_proto::gitlab::RunnerToken,
        settings: crate::relays::RunnerSettings,
    },
    RemoveRelayRunner {
        id: String,
        name: String,
    },
    /// Update the hub itself to the `vk-hub` release `release` names.
    UpdateHub {
        release: String,
    },
    /// The hub's own update: its version, whether it may update itself, and its last update.
    HubUpdate,
    ListTokenKeys,
    RotateTokenKeys,
    /// Download a release's `vk` from the configured repository: `None` for the latest.
    FetchRelease {
        version: Option<String>,
    },
    /// Download `program`'s binary from the configured release repository.
    /// A separate operation makes older hubs refuse the request; adding a field to
    /// [`Call::FetchRelease`] would make them ignore it and fetch `vk`.
    FetchProgramRelease {
        version: Option<String>,
        program: Program,
    },
    /// The latest release the configured repository publishes.
    LatestRelease,
    ListReleases,
    RemoveRelease {
        release: String,
    },
    /// The target release, and where each node stands against it.
    ShowTarget,
    /// Make a release, named by its sha256 or a prefix of it, the target.
    SetTarget {
        release: String,
    },
    ClearTarget,
    /// Let a node, by an ID prefix, or every node with `None`, be updated to the target again.
    RetryTarget {
        node: Option<String>,
    },
    /// Pack the build context at `path`, which the hub's user must be able to read, into a
    /// tools definition.
    AddTools {
        path: PathBuf,
        version: String,
    },
    ListTools,
    /// Upload the file at `path`, read by the hub, as an install medium; the path's bytes, so
    /// one that is not UTF-8 crosses whole.
    AddMedium {
        path: Vec<u8>,
        request: crate::media::Request,
    },
    ListMedia,
    /// A medium, named by its sha256 or a prefix of it.
    ShowMedium {
        medium: String,
    },
    EditMedium {
        medium: String,
        edit: crate::store::MediumEdit,
    },
    ApproveMedium {
        medium: String,
        approve: bool,
    },
    RemoveMedium {
        medium: String,
    },
    /// Rename a medium, and retag the registries holding it.
    RenameMedium {
        medium: String,
        name: String,
    },
    RemoveTools {
        tools: String,
    },
    /// Have a node build a tools definition, named by its sha256 or a prefix of it, or
    /// `builtin`; `None` for every node that can and needs to. No definition: the one the
    /// hub's `tools` setting keeps each node on.
    NodeTools {
        id: Option<String>,
        #[serde(default)]
        tools: Option<String>,
    },
    CreateRollout {
        plan: ops::RolloutPlan,
    },
    ListRollouts,
    /// Pause, resume or abort a rollout, named by its ID or a prefix of it.
    SteerRollout {
        id: String,
        action: RolloutAction,
    },
    /// Delete an ended rollout, named by its ID or a prefix of it.
    DeleteRollout {
        id: String,
    },
    /// What a fleet update to the newest version held would do.
    PreviewFleetUpdate,
    /// Start a fleet update to `version`.
    StartFleetUpdate {
        version: String,
    },
    /// Every fleet update, summarized, as many as fit the reply.
    ListFleetUpdates,
    /// The fleet update under way, or else the latest: as many members as fit the reply, the
    /// rest counted.
    CurrentFleetUpdate,
    /// Pause, resume or abort a fleet update, named by a prefix of its ID; without, the one
    /// under way, or else the latest.
    SteerFleetUpdate {
        #[serde(default)]
        id: Option<String>,
        action: crate::fleet_update::Action,
    },
    /// The latest `limit` audit lines, of one node or of all.
    Audit {
        node: Option<String>,
        limit: usize,
    },
    UiLogin {
        role: Role,
        ttl_secs: u64,
    },
    UiSessions,
    /// `None` ends every session.
    UiLogout {
        id: Option<String>,
    },
    ListAccounts,
    GrantAccount {
        email: String,
        role: Role,
    },
    RevokeAccount {
        email: String,
    },
    /// Replace a node's pools. Returns [`ops::PoolsChange`]; earlier hubs return a change flag.
    SetPools {
        id: String,
        pools: Vec<String>,
    },
    CreateKey {
        name: String,
        policy: KeyPolicy,
        ttl_secs: u64,
    },
    ListKeys,
    RevokeKey {
        name: String,
    },
    /// The latest `limit` placed jobs; with `events`, the latest that reported events.
    ListJobs {
        limit: usize,
        #[serde(default)]
        events: bool,
    },
    /// One placed job's record, and for a failed one the end of its output.
    ShowJob {
        id: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    v: u32,
    call: Call,
}

/// Read first, so a version mismatch is reported as one even when the rest does not parse.
#[derive(Deserialize)]
struct VersionProbe {
    v: u32,
}

#[derive(Serialize, Deserialize)]
enum Reply<T> {
    #[serde(rename = "ok")]
    Ok(T),
    #[serde(rename = "err")]
    Err(String),
}

/// A freshly minted enrollment token.
#[derive(Debug, Serialize, Deserialize)]
pub struct CreatedToken {
    pub token: String,
    pub expires_at: u64,
}

/// A web UI sign-in link, and when it stops working.
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginLink {
    pub url: String,
    pub expires_at: u64,
}

/// OIDC sign-in grants and their roles.
#[derive(Debug, Serialize, Deserialize)]
pub struct Accounts {
    /// Whether the running hub has `[oidc]`: grants take effect only once it does.
    pub oidc: bool,
    /// Every grant, by address, `*` first.
    pub accounts: Vec<(String, AccountRow)>,
    /// `[oidc] default_role`, used when no grant matches. Older hubs omit it and have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_role: Option<Role>,
}

/// A placed job's record and, for a finished job, its retained node-masked output tail,
/// encoded as base64 ([`crate::jobs::detail`]).
#[derive(Debug, Serialize, Deserialize)]
pub struct JobDetail {
    pub row: JobRow,
    pub output: Option<String>,
}

/// A freshly minted API key, and its row.
#[derive(Debug, Serialize, Deserialize)]
pub struct CreatedKey {
    pub key: String,
    pub row: KeyRow,
}

/// Bind the admin socket at `path`, replacing one a hub that is gone left behind.
///
/// A socket that answers is a live hub's and is refused; anything at `path` that is not a
/// socket is refused untouched, since a `connect` to a regular file fails the same way a
/// stale socket does.
///
/// Returned ready for the runtime, so every way serving it can fail fails here, at startup.
pub fn bind(path: &Path) -> Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => bail!(
            "{} is not a socket; it is left alone rather than replaced",
            path.display()
        ),
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => bail!(
                "another vk-hub is already serving {} — only one may use a data directory",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => {
                return Err(anyhow!(e).context(format!("probing {}", path.display())));
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow!(e).context(format!("inspecting {}", path.display()))),
    }
    let listener = vk_fs::bind_private(path)
        .with_context(|| format!("binding the admin socket at {}", path.display()))?;
    listener
        .set_nonblocking(true)
        .context("making the admin socket non-blocking")?;
    UnixListener::from_std(listener).context("serving the admin socket")
}

/// Serve the admin socket until the process ends. While the hub's gate is closed for
/// handover, connections wait in the backlog for the release. A failed connection fails
/// only itself.
pub async fn serve(listener: UnixListener, hub: Arc<Hub>) {
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let own_uid = unsafe { libc::geteuid() };
    let mut refused = std::collections::HashSet::new();
    let gate = hub.handover.gate.clone();
    loop {
        // Counted from accept on, as the hub drains before it hands over.
        let (accepted, live) = gate.accept(|| listener.accept()).await;
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("vk-hub: admin socket accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let uid = match stream.peer_cred() {
            Ok(cred) => cred.uid(),
            Err(e) => {
                eprintln!("vk-hub: admin socket: refusing a peer with unreadable credentials: {e}");
                continue;
            }
        };
        if uid != own_uid && uid != 0 {
            // One line per uid, so a peer retrying cannot fill the journal.
            if refused.insert(uid) {
                eprintln!(
                    "vk-hub: admin socket: refusing uid {uid} — only uid {own_uid} and root may \
                     administer the hub"
                );
            }
            continue;
        }
        let hub = hub.clone();
        tokio::spawn(async move {
            let _live = live;
            if let Err(e) = serve_one(stream, hub, uid).await {
                eprintln!("vk-hub: admin socket: {e:#}");
            }
        });
    }
}

async fn serve_one(mut stream: UnixStream, hub: Arc<Hub>, uid: u32) -> Result<()> {
    let mut body = Vec::new();
    tokio::time::timeout(
        IO_TIMEOUT,
        (&mut stream).take(MAX_REQUEST + 1).read_to_end(&mut body),
    )
    .await
    .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to send its request"))?
    .context("reading an admin request")?;
    if body.len() as u64 > MAX_REQUEST {
        bail!("an admin request may not exceed {MAX_REQUEST} bytes");
    }
    // A connect with no request is `Client::connect`'s liveness probe.
    if body.is_empty() {
        return Ok(());
    }
    // Held until answered: an update of the hub would cut it, so neither starts while the
    // other runs.
    let long = serde_json::from_slice::<Envelope>(&body)
        .is_ok_and(|e| e.v == PROTOCOL_VERSION && is_long(&e.call));
    let (_long, refused) = match long.then(|| hub.handover.long_call()).transpose() {
        Ok(guard) => (guard, None),
        Err(e) => (None, Some(e)),
    };
    let done = match (refused, fetch_call(&body)) {
        (Some(e), _) => Some(Err(e)),
        (None, Some(call)) => Some(dispatch_fetch(call, &hub, uid).await),
        (None, None) => None,
    };
    let reply = tokio::task::spawn_blocking(move || {
        match done.unwrap_or_else(|| dispatch(&body, &hub, uid)) {
            Ok(value) => serde_json::to_vec(&Reply::Ok(value)),
            Err(e) => serde_json::to_vec(&Reply::<()>::Err(format!("{e:#}"))),
        }
    })
    .await
    .context("running an admin operation")?
    .context("encoding an admin reply")?;
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(&reply).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to read its reply"))?
    .context("writing an admin reply")
}

/// Whether `call` adds or fetches a release or tools, or uploads or renames a medium, and may
/// outlast an update's grace period.
/// A latest-release check only reads and can be repeated. Fetches also hold their own long-call
/// guard ([`crate::fetch::start`]), including those started by the web UI.
fn is_long(call: &Call) -> bool {
    matches!(
        call,
        Call::AddRelease { .. }
            | Call::AddTools { .. }
            | Call::AddMedium { .. }
            | Call::RenameMedium { .. }
            | Call::FetchRelease { .. }
            | Call::FetchProgramRelease { .. }
    )
}

/// A `vk-hub media list` entry, omitting descriptions so the full list fits in one reply.
#[derive(Debug, Serialize, Deserialize)]
pub struct MediumSummary {
    pub sha256: String,
    pub kind: crate::store::MediumKind,
    pub size: u64,
    pub approved: bool,
    pub file_name: String,
    /// The registries holding it, once each.
    pub registries: Vec<String>,
}

impl From<Medium> for MediumSummary {
    fn from(m: Medium) -> Self {
        let mut registries: Vec<String> = Vec::new();
        for l in m.row.locations {
            if !registries.contains(&l.registry) {
                registries.push(l.registry);
            }
        }
        MediumSummary {
            sha256: m.sha256,
            kind: m.row.info.kind,
            size: m.row.size,
            approved: m.approved,
            file_name: m.row.file_name,
            registries,
        }
    }
}

/// The path whose bytes a call carries.
fn path_of(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

/// Extract calls that await network I/O on the runtime rather than a blocking thread.
/// Leave other calls, including version mismatches, to [`dispatch`].
fn fetch_call(body: &[u8]) -> Option<Call> {
    let probe: VersionProbe = serde_json::from_slice(body).ok()?;
    if probe.v != PROTOCOL_VERSION {
        return None;
    }
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    matches!(
        envelope.call,
        Call::FetchRelease { .. }
            | Call::FetchProgramRelease { .. }
            | Call::LatestRelease
            | Call::UpdateHub { .. }
            | Call::AddMedium { .. }
            | Call::RenameMedium { .. }
    )
    .then_some(envelope.call)
}

async fn dispatch_fetch(call: Call, hub: &Arc<Hub>, uid: u32) -> Result<serde_json::Value> {
    let actor = format!("uid {uid}");
    match call {
        Call::FetchRelease { version } => fetch(hub, &actor, Program::Vk, version).await,
        Call::FetchProgramRelease { version, program } => {
            fetch(hub, &actor, program, version).await
        }
        Call::LatestRelease => Ok(serde_json::to_value(crate::fetch::latest(hub).await?)?),
        Call::AddMedium { path, request } => Ok(serde_json::to_value(
            crate::media::add_path(hub, &actor, &path_of(path), request)
                .await?
                .medium,
        )?),
        Call::RenameMedium { medium, name } => {
            let hub2 = hub.clone();
            let sha = tokio::task::spawn_blocking(move || hub2.db.resolve_medium(&medium))
                .await
                .context("finding the medium")??
                .sha256;
            Ok(serde_json::to_value(
                crate::media::rename(hub, &actor, &sha, &name, None).await?,
            )?)
        }
        // Started with the hub at hand to hand over from; answered before it does.
        Call::UpdateHub { release } => {
            let hub = hub.clone();
            let id =
                tokio::task::spawn_blocking(move || crate::update::start(&hub, &actor, &release))
                    .await
                    .context("starting the hub's update")??;
            Ok(serde_json::to_value(id)?)
        }
        _ => bail!("not a fetch"),
    }
}

/// Fetch `program`'s `version`, `None` for the latest, as `actor`, and wait until it is held.
async fn fetch(
    hub: &Arc<Hub>,
    actor: &str,
    program: Program,
    version: Option<String>,
) -> Result<serde_json::Value> {
    let version = match version {
        Some(v) => crate::fetch::wanted(&v)?,
        None => None,
    };
    let release = crate::fetch::start(hub, actor, &[program], version)?
        .await
        .context("fetching the release")?
        .pop()
        .context("the fetch reported no outcome")??;
    Ok(serde_json::to_value(release)?)
}

pub(crate) fn dispatch(body: &[u8], hub: &Hub, uid: u32) -> Result<serde_json::Value> {
    let probe: VersionProbe =
        serde_json::from_slice(body).context("this does not look like a vk-hub admin request")?;
    if probe.v != PROTOCOL_VERSION {
        bail!(
            "the running vk-hub speaks admin protocol v{PROTOCOL_VERSION}, the caller v{} — \
             restart the hub so both are this build",
            probe.v
        );
    }
    let envelope: Envelope = serde_json::from_slice(body).context(
        "the running vk-hub does not understand this operation — it is older than the CLI; \
         restart it",
    )?;
    let actor = format!("uid {uid}");
    let value = match envelope.call {
        Call::CreateToken {
            ttl_secs,
            kind,
            url,
        } => {
            let (token, expires_at) = hub.db.create_token_for(
                kind,
                Duration::from_secs(ttl_secs),
                url.as_deref(),
                &actor,
                crate::now_secs(),
            )?;
            // The token itself is never logged: it is the credential.
            eprintln!(
                "vk-hub: admin: uid {uid} issued a {} enrollment token valid for {ttl_secs}s",
                kind.name()
            );
            serde_json::to_value(CreatedToken { token, expires_at })?
        }
        Call::ListNodes => serde_json::to_value(ops::node_views(hub)?)?,
        Call::ShowSettings => serde_json::to_value(hub.db.settings_layers()?)?,
        Call::SetSetting { node, key, value } => serde_json::to_value(crate::settings::set(
            hub,
            &actor,
            node.as_deref(),
            &key,
            value,
        )?)?,
        Call::Workloads { node } => {
            serde_json::to_value(ops::workloads(hub, node.as_deref(), MAX_REPLY_VALUE)?)?
        }
        Call::SetCeiling { id, ceiling } => {
            serde_json::to_value(ops::set_ceiling(hub, &actor, &id, ceiling)?)?
        }
        Call::SetAcquisition { id, acquisition } => {
            serde_json::to_value(ops::set_acquisition(hub, &actor, &id, acquisition)?)?
        }
        Call::Command { id, operation } => {
            serde_json::to_value(ops::command(hub, &actor, &id, operation)?)?
        }
        Call::UpdateNode { id, release, force } => {
            serde_json::to_value(ops::update(hub, &actor, &id, &release, force)?)?
        }
        Call::AddRelease {
            path,
            version,
            signature,
            program,
        } => serde_json::to_value(crate::releases::add(
            hub,
            &actor,
            &path,
            crate::releases::program(program.as_deref())?,
            &version,
            signature,
        )?)?,
        Call::ListRegistries => serde_json::to_value(crate::registries::views(hub)?)?,
        Call::ShowRegistry { id } => serde_json::to_value(crate::registries::detail(hub, &id)?)?,
        Call::RemoveRegistry { id } => {
            let removed = crate::registries::remove(hub, &actor, &id)?;
            eprintln!(
                "vk-hub: admin: uid {uid} removed registry {} ({})",
                vk_hub_proto::display_safe(&id),
                if removed {
                    "applied"
                } else {
                    "no such registry"
                }
            );
            serde_json::to_value(removed)?
        }
        Call::SetRegistryReadOnly { id, read_only } => {
            serde_json::to_value(crate::registries::read_only(hub, &actor, &id, read_only)?)?
        }
        Call::SetRegistryGc { id, gc } => {
            serde_json::to_value(crate::registries::gc_schedule(hub, &actor, &id, gc)?)?
        }
        Call::SetRegistryFlat { id, edit } => {
            serde_json::to_value(crate::registries::flat(hub, &actor, &id, edit)?)?
        }
        Call::RegistryGc {
            id,
            retention_days,
            grace_days,
            dry_run,
        } => serde_json::to_value(crate::registries::gc(
            hub,
            &actor,
            &id,
            retention_days,
            grace_days,
            dry_run,
        )?)?,
        Call::UpdateRegistry { id, release } => {
            serde_json::to_value(crate::registries::update(hub, &actor, &id, &release)?)?
        }
        Call::DeleteFromRegistry { id, what } => {
            serde_json::to_value(crate::registries::delete(hub, &actor, &id, what)?)?
        }
        Call::SetRegistryUrl { id, url } => bind_registry(hub, &actor, &id, url, None)?,
        Call::BindRegistry { id, url, ca_pem } => bind_registry(hub, &actor, &id, url, ca_pem)?,
        Call::MintRegistryToken {
            id,
            grants,
            pipeline,
            ttl_secs,
        } => {
            let grants = grants
                .iter()
                .map(|g| crate::tokens::parse_grant(g))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| anyhow!(e))?;
            let token = crate::tokens::mint(
                hub,
                &actor,
                &id,
                grants,
                pipeline,
                Duration::from_secs(ttl_secs),
            )?;
            // `mint` logs it by jti; the token itself is never logged: it is the credential.
            serde_json::to_value(token)?
        }
        Call::ListNamespaces { id } => serde_json::to_value(hub.db.namespaces(&id)?)?,
        Call::PutNamespace {
            id,
            name,
            path,
            retention_hours,
            alias,
            isolate,
            grants,
        } => {
            let (grants, node_grants) =
                crate::store::parse_grants(&grants).map_err(|e| anyhow!(e))?;
            let keep_isolate = isolate.is_none();
            let ns = crate::store::NamespaceRow {
                name,
                path,
                retention_hours,
                alias,
                isolate: isolate.unwrap_or_default(),
                grants,
                node_grants,
                created_at: crate::now_secs(),
                created_by: actor.clone(),
            };
            let ns = crate::registries::put_namespace_with(
                hub,
                &actor,
                &id,
                ns,
                keep_isolate,
                crate::store::Expect::Any,
            )?;
            eprintln!(
                "vk-hub: admin: {actor} set namespace {} of registry {}",
                vk_hub_proto::display_safe(&ns.name),
                vk_hub_proto::display_safe(&id)
            );
            serde_json::to_value(ns)?
        }
        Call::RemoveNamespace { id, name } => {
            let removed = crate::registries::remove_namespace(hub, &actor, &id, &name, None)?;
            if removed {
                eprintln!(
                    "vk-hub: admin: {actor} removed namespace {} of registry {}",
                    vk_hub_proto::display_safe(&name),
                    vk_hub_proto::display_safe(&id)
                );
            }
            serde_json::to_value(removed)?
        }
        Call::ListEgressRules => serde_json::to_value(crate::egress::rules::list(hub)?)?,
        Call::PutEgressRule { change, exists } => {
            let (row, changed) = crate::egress::rules::put(hub, &actor, change, exists)?;
            if changed {
                eprintln!(
                    "vk-hub: admin: {actor} set egress rule {} (version {})",
                    row.name, row.version
                );
            }
            serde_json::to_value((row, changed))?
        }
        Call::RemoveEgressRule { name } => {
            let removed = crate::egress::rules::remove(hub, &actor, &name)?;
            if removed {
                eprintln!(
                    "vk-hub: admin: {actor} removed egress rule {}",
                    vk_hub_proto::display_safe(&name)
                );
            }
            serde_json::to_value(removed)?
        }
        Call::ResolveEgress { claims } => {
            serde_json::to_value(crate::egress::rules::resolve(hub, &claims)?)?
        }
        Call::ListDirSubjects => serde_json::to_value(crate::dir_subjects::list(&hub.db)?)?,
        Call::PutDirSubject {
            name,
            subject,
            expect,
        } => {
            let (row, changed) = crate::dir_subjects::put(hub, &actor, &name, &subject, expect)?;
            if changed {
                eprintln!(
                    "vk-hub: admin: {actor} set subject {} (version {}, generation {})",
                    row.name, row.version, row.generation
                );
            }
            serde_json::to_value((row, changed))?
        }
        Call::RemoveDirSubject { name, expect } => {
            let removed = crate::dir_subjects::remove(hub, &actor, &name, expect)?;
            if removed {
                eprintln!(
                    "vk-hub: admin: {actor} removed subject {}",
                    vk_hub_proto::display_safe(&name)
                );
            }
            serde_json::to_value(removed)?
        }
        Call::ExplainDirSubjects { probe } => {
            serde_json::to_value(crate::dir_subjects::explain(&hub.db, &probe)?)?
        }
        Call::ListGitlabs => serde_json::to_value(hub.db.gitlabs()?)?,
        Call::PendingGitlabs => serde_json::to_value(hub.db.pending_gitlabs()?)?,
        Call::AddGitlab { name, url } => {
            let row = hub.db.add_gitlab(&name, &url, &actor, crate::now_secs())?;
            hub.clients_changed();
            crate::relays::server_changed(hub, &row.url)?;
            eprintln!(
                "vk-hub: admin: {actor} added GitLab instance {name} at {}",
                row.url
            );
            serde_json::to_value(row)?
        }
        Call::RemoveGitlab { name } => {
            let removed = hub.db.remove_gitlab(&name, &actor, crate::now_secs())?;
            if removed {
                hub.clients_changed();
                eprintln!(
                    "vk-hub: admin: {actor} removed GitLab instance {}",
                    vk_hub_proto::display_safe(&name)
                );
            }
            serde_json::to_value(removed)?
        }
        Call::RejectGitlab { url } => {
            let (url, changed) = hub.db.reject_gitlab(&url, &actor, crate::now_secs())?;
            if changed {
                crate::relays::server_changed(hub, &url)?;
                eprintln!("vk-hub: admin: {actor} rejected GitLab server {url}");
            }
            serde_json::to_value(changed)?
        }
        Call::ForgetGitlab { url } => {
            let (url, changed) = hub.db.forget_gitlab(&url, &actor, crate::now_secs())?;
            if changed {
                crate::relays::server_changed(hub, &url)?;
                eprintln!("vk-hub: admin: {actor} forgot rejected GitLab server {url}");
            }
            serde_json::to_value(changed)?
        }
        Call::ListRejectedGitlabs => serde_json::to_value(hub.db.rejected_gitlabs()?)?,
        Call::GetCapacityPolicy => serde_json::to_value(hub.db.capacity_policy()?)?,
        Call::GetCapacityConversion => serde_json::to_value(hub.db.capacity_conversion()?)?,
        Call::SetCapacityPolicy { policy, expected } => {
            let changed =
                hub.db
                    .replace_capacity_policy_if(&policy, &expected, &actor, crate::now_secs())?;
            if changed {
                hub.touch();
                hub.clients_changed();
            }
            serde_json::to_value(changed)?
        }
        Call::ListProjects { gitlab } => {
            serde_json::to_value(hub.db.gitlab_projects(gitlab.as_deref())?)?
        }
        Call::DecideProjects {
            gitlab,
            projects,
            decision,
        } => {
            let n =
                hub.db
                    .decide_projects(&gitlab, &projects, decision, &actor, crate::now_secs())?;
            if n > 0 {
                hub.touch();
                hub.clients_changed();
                eprintln!(
                    "vk-hub: admin: {actor} {} {n} project(s) of GitLab instance {}",
                    match decision {
                        crate::store::Decision::Approve => "approved",
                        crate::store::Decision::Reject => "rejected",
                    },
                    vk_hub_proto::display_safe(&gitlab)
                );
            }
            serde_json::to_value(n)?
        }
        Call::ForgetProjects { gitlab, ids } => {
            let n = hub
                .db
                .forget_projects(&gitlab, &ids, &actor, crate::now_secs())?;
            if n > 0 {
                hub.touch();
                hub.clients_changed();
                eprintln!(
                    "vk-hub: admin: {actor} forgot {n} project(s) of GitLab instance {}",
                    vk_hub_proto::display_safe(&gitlab)
                );
            }
            serde_json::to_value(n)?
        }
        Call::ListRelays => serde_json::to_value(crate::relays::views(hub)?)?,
        Call::ShowRelay { id } => {
            let shown = match crate::relays::detail(hub, &id)? {
                Some(view) => Some((view, hub.db.relay_commands(&id)?)),
                None => None,
            };
            serde_json::to_value(shown)?
        }
        Call::UpdateRelay { id, release } => {
            serde_json::to_value(crate::relays::update(hub, &actor, &id, &release)?)?
        }
        Call::AddRelayRunner {
            id,
            name,
            token,
            settings,
        } => serde_json::to_value(crate::relays::add_runner(
            hub, &actor, &id, &name, token, settings, None,
        )?)?,
        Call::RemoveRelayRunner { id, name } => {
            serde_json::to_value(crate::relays::remove_runner(hub, &actor, &id, &name, None)?)?
        }
        Call::HubUpdate => serde_json::to_value(crate::update::status(hub))?,
        Call::UpdateHub { .. } => bail!("an update of the hub is started on the runtime"),
        Call::RemoveRelay { id } => {
            let removed = crate::relays::remove(hub, &actor, &id)?;
            eprintln!(
                "vk-hub: admin: {actor} removed relay {} ({})",
                vk_hub_proto::display_safe(&id),
                if removed { "applied" } else { "no such relay" }
            );
            serde_json::to_value(removed)?
        }
        Call::ListTokenKeys => serde_json::to_value(hub.db.token_keys()?)?,
        Call::RotateTokenKeys => {
            let row = crate::tokens::rotate(hub, &actor)?;
            eprintln!(
                "vk-hub: admin: {actor} made token-signing key {} the signer",
                row.public.kid
            );
            serde_json::to_value(row)?
        }
        Call::FetchRelease { .. }
        | Call::FetchProgramRelease { .. }
        | Call::LatestRelease
        | Call::AddMedium { .. }
        | Call::RenameMedium { .. } => {
            bail!("a fetch, an upload or a rename is served on its own path")
        }
        Call::ListReleases => serde_json::to_value(hub.db.releases()?)?,
        Call::RemoveRelease { release } => {
            let release = hub.db.resolve_release(&release)?;
            let removed = crate::releases::remove(hub, &actor, &release.sha256)?;
            serde_json::to_value(removed.then_some(release))?
        }
        Call::ShowTarget => serde_json::to_value(ops::target_view(hub)?)?,
        Call::SetTarget { release } => {
            serde_json::to_value(ops::set_target(hub, &actor, &release)?)?
        }
        Call::ClearTarget => serde_json::to_value(ops::clear_target(hub, &actor)?)?,
        Call::RetryTarget { node } => {
            serde_json::to_value(ops::retry_target(hub, &actor, node.as_deref())?)?
        }
        Call::AddTools { path, version } => {
            serde_json::to_value(crate::tools::add(hub, &actor, &path, &version)?)?
        }
        Call::ListTools => serde_json::to_value(hub.db.tools_list()?)?,
        Call::ListMedia => serde_json::to_value(
            hub.db
                .media()?
                .into_iter()
                .map(MediumSummary::from)
                .collect::<Vec<_>>(),
        )?,
        Call::ShowMedium { medium } => serde_json::to_value(hub.db.resolve_medium(&medium)?)?,
        Call::EditMedium { medium, edit } => {
            let sha = hub.db.resolve_medium(&medium)?.sha256;
            serde_json::to_value(crate::media::edit(hub, &actor, &sha, &edit, None)?)?
        }
        Call::ApproveMedium { medium, approve } => {
            let sha = hub.db.resolve_medium(&medium)?.sha256;
            serde_json::to_value(crate::media::approve(hub, &actor, &sha, approve)?)?
        }
        Call::RemoveMedium { medium } => {
            let sha = hub.db.resolve_medium(&medium)?.sha256;
            serde_json::to_value(crate::media::remove(hub, &actor, &sha, None)?)?
        }
        Call::RemoveTools { tools } => {
            let tools = hub.db.resolve_tools(&tools)?;
            let removed = crate::tools::remove(hub, &actor, &tools.sha256)?;
            serde_json::to_value(removed.then_some(tools))?
        }
        Call::NodeTools {
            id: Some(id),
            tools,
        } => serde_json::to_value(vec![ops::ToolsIssued {
            command: Some(ops::tools(hub, &actor, &id, tools.as_deref())?.id),
            hostname: hub.db.node(&id)?.map(|n| n.hostname).unwrap_or_default(),
            skipped: None,
            id,
        }])?,
        Call::NodeTools { id: None, tools } => {
            serde_json::to_value(ops::tools_all(hub, &actor, tools.as_deref())?)?
        }
        Call::CreateRollout { plan } => {
            serde_json::to_value(ops::create_rollout(hub, &actor, &plan)?)?
        }
        Call::ListRollouts => serde_json::to_value(ops::rollouts(hub)?)?,
        Call::SteerRollout { id, action } => {
            serde_json::to_value(ops::steer_rollout(hub, &actor, &id, action)?)?
        }
        Call::DeleteRollout { id } => {
            let Some(deleted) = ops::delete_rollout(hub, &actor, &id, DeleteRule::Ended)? else {
                bail!("there is no rollout {id}");
            };
            serde_json::to_value(deleted)?
        }
        Call::PreviewFleetUpdate => serde_json::to_value(crate::fleet_update::preview(hub)?)?,
        Call::StartFleetUpdate { version } => serde_json::to_value(
            crate::fleet_update::start(hub, &actor, &version, None)?.fit(MAX_REPLY_VALUE),
        )?,
        Call::ListFleetUpdates => serde_json::to_value(fleet_updates(hub)?)?,
        Call::CurrentFleetUpdate => serde_json::to_value(
            crate::fleet_update::current(hub)?.map(|f| f.fit(MAX_REPLY_VALUE)),
        )?,
        Call::SteerFleetUpdate { id, action } => serde_json::to_value(
            crate::fleet_update::steer(hub, &actor, id.as_deref(), action)?.fit(MAX_REPLY_VALUE),
        )?,
        Call::Audit { node, limit } => serde_json::to_value(audit(hub, node.as_deref(), limit)?)?,
        Call::UiLogin { role, ttl_secs } => {
            let Some(base) = &hub.ui_url else {
                bail!("the web UI is off; set ui_addr in the hub's config to turn it on");
            };
            let (token, expires_at) = hub.db.create_login(
                role,
                Duration::from_secs(ttl_secs),
                &actor,
                crate::now_secs(),
            )?;
            // The link is a credential: it goes to the caller alone, never to the hub's log.
            eprintln!(
                "vk-hub: admin: {actor} issued a sign-in link for the {} role, valid for \
                 {ttl_secs}s",
                role.name()
            );
            serde_json::to_value(LoginLink {
                url: format!("{base}{}?t={token}", crate::ui::LOGIN_PATH),
                expires_at,
            })?
        }
        Call::UiSessions => serde_json::to_value(hub.db.ui_sessions(crate::now_secs())?)?,
        Call::UiLogout { id } => {
            let ended = hub
                .db
                .end_ui_sessions(id.as_deref(), &actor, crate::now_secs())?;
            if ended > 0 {
                eprintln!("vk-hub: admin: {actor} ended {ended} web UI session(s)");
                // Their pages' live updates end on it.
                hub.sessions_changed();
            }
            serde_json::to_value(ended)?
        }
        Call::ListAccounts => serde_json::to_value(Accounts {
            oidc: hub.oidc,
            accounts: hub.db.accounts()?,
            default_role: hub.db.oidc_default_role(),
        })?,
        Call::GrantAccount { email, role } => {
            serde_json::to_value(ops::set_account(hub, &actor, &email, Some(role), false)?)?
        }
        Call::RevokeAccount { email } => {
            serde_json::to_value(ops::set_account(hub, &actor, &email, None, false)?)?
        }
        Call::SetPools { id, pools } => {
            serde_json::to_value(ops::set_pools(hub, &actor, &id, &pools)?)?
        }
        Call::CreateKey {
            name,
            policy,
            ttl_secs,
        } => {
            let (key, row) = hub.db.create_api_key(
                &name,
                &policy,
                Duration::from_secs(ttl_secs),
                &actor,
                crate::now_secs(),
            )?;
            hub.clients_changed();
            // The key itself is never logged: it is the credential.
            eprintln!("vk-hub: admin: {actor} created API key {name}");
            serde_json::to_value(CreatedKey { key, row })?
        }
        Call::ListKeys => serde_json::to_value(hub.db.api_keys()?)?,
        Call::RevokeKey { name } => {
            let revoked = hub.db.revoke_api_key(&name, &actor, crate::now_secs())?;
            if revoked {
                hub.clients_changed();
                eprintln!("vk-hub: admin: {actor} revoked API key {name}");
            }
            serde_json::to_value(revoked)?
        }
        Call::ListJobs { limit, events } => {
            let limit = limit.min(10_000);
            let rows = if events {
                let filter = crate::store::JobFilter {
                    events: true,
                    ..Default::default()
                };
                let page = crate::jobs::history(hub, &filter, None, limit)?;
                if page.reading {
                    bail!("the hub is still reading the job history: try again shortly");
                }
                (page.rows.into_iter())
                    .map(|(_, id, row)| (id, row))
                    .collect()
            } else {
                crate::jobs::listing(hub, limit)?
            };
            serde_json::to_value(rows)?
        }
        Call::ShowJob { id } => {
            let detail = crate::jobs::detail(hub, &id)?.map(|(row, output)| JobDetail {
                row,
                output: output.as_deref().map(vk_hub_proto::to_base64),
            });
            serde_json::to_value(detail)?
        }
        Call::RemoveNode { id } => {
            let removed = crate::ops::remove_node(hub, &actor, &id)?;
            eprintln!(
                "vk-hub: admin: uid {uid} removed node {} ({})",
                vk_hub_proto::display_safe(&id),
                if removed { "applied" } else { "no such node" }
            );
            serde_json::to_value(removed)?
        }
    };
    Ok(value)
}

/// Every fleet update, summarized, the one under way first: as many as fit the reply, since
/// they are never removed.
fn fleet_updates(hub: &Hub) -> Result<Vec<crate::fleet_update::Summary>> {
    let mut bytes = 0usize;
    Ok(crate::fleet_update::list(hub)?
        .into_iter()
        .take_while(|s| {
            let size = serde_json::to_vec(s).map_or(usize::MAX, |j| j.len().saturating_add(1));
            bytes = bytes.saturating_add(size);
            bytes <= MAX_REPLY_VALUE
        })
        .collect())
}

/// The latest `limit` audit lines, of `node` or of all, oldest first: as many of them as fit
/// the reply, since a line can carry what a node reported at length.
fn audit(hub: &Hub, node: Option<&str>, limit: usize) -> Result<Vec<AuditRow>> {
    let mut bytes = 0usize;
    let mut rows: Vec<AuditRow> = hub
        .db
        .audit_page(node, None, limit)?
        .into_iter()
        .map(|(_, row)| row)
        .take_while(|row| {
            let size = serde_json::to_vec(row).map_or(usize::MAX, |j| j.len().saturating_add(1));
            bytes = bytes.saturating_add(size);
            bytes <= MAX_REPLY_VALUE
        })
        .collect();
    rows.reverse();
    Ok(rows)
}

/// Namespace input from the CLI; the hub parses its grant lines.
pub struct NamespaceInput {
    pub name: String,
    pub path: String,
    pub retention_hours: Option<u64>,
    pub alias: Option<String>,
    pub isolate: Vec<String>,
    pub grants: Vec<String>,
}

/// The running hub, reached over its admin socket. One short connection per call.
pub struct Client {
    path: PathBuf,
}

impl Client {
    /// Dial `path` once to find out whether a hub is listening. The `io::Error` is passed
    /// through so its kind can tell "no hub running" from "not yours".
    pub fn connect(path: &Path) -> std::io::Result<Self> {
        drop(std::os::unix::net::UnixStream::connect(path)?);
        Ok(Client {
            path: path.to_path_buf(),
        })
    }

    #[cfg(test)]
    pub fn create_token_for(&self, kind: TokenKind, ttl: Duration) -> Result<CreatedToken> {
        self.create_token_bound(kind, ttl, None)
    }

    /// [`Client::create_token_for`], binding the registry it enrolls to `url`.
    pub fn create_token_bound(
        &self,
        kind: TokenKind,
        ttl: Duration,
        url: Option<String>,
    ) -> Result<CreatedToken> {
        self.call(Call::CreateToken {
            ttl_secs: ttl.as_secs(),
            kind,
            url,
        })
    }

    /// Whether it changed.
    /// Bind registry `id` to `url` and, when given, the CA `ca_pem`.
    pub fn set_registry_url(
        &self,
        id: &str,
        url: Option<String>,
        ca_pem: Option<String>,
    ) -> Result<bool> {
        match ca_pem {
            None => self.call(Call::SetRegistryUrl {
                id: id.to_string(),
                url,
            }),
            ca_pem => self.call(Call::BindRegistry {
                id: id.to_string(),
                url,
                ca_pem,
            }),
        }
    }

    pub fn mint_registry_token(
        &self,
        id: &str,
        grants: Vec<String>,
        pipeline: Option<String>,
        ttl: Duration,
    ) -> Result<String> {
        self.call(Call::MintRegistryToken {
            id: id.to_string(),
            grants,
            pipeline,
            ttl_secs: ttl.as_secs(),
        })
    }

    pub fn namespaces(&self, id: &str) -> Result<Vec<crate::store::NamespaceRow>> {
        self.call(Call::ListNamespaces { id: id.to_string() })
    }

    pub fn put_namespace(
        &self,
        id: &str,
        ns: NamespaceInput,
    ) -> Result<crate::store::NamespaceRow> {
        self.call(Call::PutNamespace {
            id: id.to_string(),
            name: ns.name,
            path: ns.path,
            retention_hours: ns.retention_hours,
            alias: ns.alias,
            isolate: Some(ns.isolate),
            grants: ns.grants,
        })
    }

    /// Whether there was one.
    pub fn remove_namespace(&self, id: &str, name: &str) -> Result<bool> {
        self.call(Call::RemoveNamespace {
            id: id.to_string(),
            name: name.to_string(),
        })
    }

    pub fn dir_subjects(&self) -> Result<crate::dir_subjects::Subjects> {
        self.call(Call::ListDirSubjects)
    }

    /// The subject as stored, and whether it changed.
    pub fn put_dir_subject(
        &self,
        name: &str,
        subject: crate::dirs::DirSubject,
        expect: Option<u64>,
    ) -> Result<(crate::store::SubjectRow, bool)> {
        self.call(Call::PutDirSubject {
            name: name.to_string(),
            subject,
            expect,
        })
    }

    /// Return whether the named subject existed.
    pub fn remove_dir_subject(&self, name: &str, expect: Option<u64>) -> Result<bool> {
        self.call(Call::RemoveDirSubject {
            name: name.to_string(),
            expect,
        })
    }

    pub fn explain_dir_subjects(
        &self,
        probe: crate::dir_subjects::Probe,
    ) -> Result<crate::dir_subjects::Explained> {
        self.call(Call::ExplainDirSubjects { probe })
    }

    pub fn egress_rules(&self) -> Result<crate::egress::rules::Rules> {
        self.call(Call::ListEgressRules)
    }

    /// The rule as stored, and whether it changed.
    pub fn put_egress_rule(
        &self,
        change: crate::egress::rules::Change,
        exists: bool,
    ) -> Result<(crate::store::EgressRuleRow, bool)> {
        self.call(Call::PutEgressRule { change, exists })
    }

    /// Whether there was one.
    pub fn remove_egress_rule(&self, name: &str) -> Result<bool> {
        self.call(Call::RemoveEgressRule {
            name: name.to_string(),
        })
    }

    pub fn resolve_egress(
        &self,
        claims: crate::egress::rules::Claims,
    ) -> Result<vk_hub_proto::egress::HubEgress> {
        self.call(Call::ResolveEgress { claims })
    }

    pub fn gitlabs(&self) -> Result<Vec<(String, crate::store::GitlabRow)>> {
        self.call(Call::ListGitlabs)
    }

    pub fn add_gitlab(&self, name: &str, url: &str) -> Result<crate::store::GitlabRow> {
        self.call(Call::AddGitlab {
            name: name.to_string(),
            url: url.to_string(),
        })
    }

    pub fn pending_gitlabs(&self) -> Result<Vec<crate::store::PendingGitlab>> {
        self.call(Call::PendingGitlabs)
    }

    /// Whether it was not rejected already.
    pub fn reject_gitlab(&self, url: &str) -> Result<bool> {
        self.call(Call::RejectGitlab {
            url: url.to_string(),
        })
    }

    /// Whether it was rejected.
    pub fn forget_gitlab(&self, url: &str) -> Result<bool> {
        self.call(Call::ForgetGitlab {
            url: url.to_string(),
        })
    }

    pub fn rejected_gitlabs(&self) -> Result<Vec<(String, crate::store::RejectedGitlab)>> {
        self.call(Call::ListRejectedGitlabs)
    }

    pub fn capacity_policy(&self) -> Result<crate::policy::Policy> {
        self.call(Call::GetCapacityPolicy)
    }

    pub fn capacity_conversion(&self) -> Result<Option<crate::store::ConversionNote>> {
        self.call(Call::GetCapacityConversion)
    }

    pub fn set_capacity_policy(
        &self,
        policy: crate::policy::Policy,
        expected: String,
    ) -> Result<bool> {
        self.call(Call::SetCapacityPolicy { policy, expected })
    }

    pub fn gitlab_projects(&self, gitlab: Option<&str>) -> Result<Vec<crate::store::ProjectView>> {
        self.call(Call::ListProjects {
            gitlab: gitlab.map(str::to_string),
        })
    }

    /// How many changed.
    pub fn decide_projects(
        &self,
        gitlab: &str,
        projects: Vec<crate::store::ProjectRef>,
        decision: crate::store::Decision,
    ) -> Result<usize> {
        self.call(Call::DecideProjects {
            gitlab: gitlab.to_string(),
            projects,
            decision,
        })
    }

    /// How many there were.
    pub fn forget_projects(&self, gitlab: &str, ids: Vec<u64>) -> Result<usize> {
        self.call(Call::ForgetProjects {
            gitlab: gitlab.to_string(),
            ids,
        })
    }

    pub fn list_relays(&self) -> Result<Vec<crate::relays::RelayView>> {
        self.call(Call::ListRelays)
    }

    /// The relay, with the commands the hub issued it.
    pub fn show_relay(
        &self,
        id: &str,
    ) -> Result<Option<(crate::relays::RelayView, Vec<crate::store::RelayCommandRow>)>> {
        self.call(Call::ShowRelay { id: id.to_string() })
    }

    /// Whether there was such a relay to remove.
    pub fn remove_relay(&self, id: &str) -> Result<bool> {
        self.call(Call::RemoveRelay { id: id.to_string() })
    }

    /// Update the hub itself: the update's ID.
    pub fn update_hub(&self, release: &str) -> Result<String> {
        self.call(Call::UpdateHub {
            release: release.to_string(),
        })
    }

    pub fn hub_update(&self) -> Result<crate::update::Status> {
        self.call(Call::HubUpdate)
    }

    /// Add runner `name` to relay `id`. Return the issued command without its token.
    pub fn add_relay_runner(
        &self,
        id: &str,
        name: &str,
        token: vk_hub_proto::gitlab::RunnerToken,
        settings: crate::relays::RunnerSettings,
    ) -> Result<vk_hub_proto::gitlab::Command> {
        self.call(Call::AddRelayRunner {
            id: id.to_string(),
            name: name.to_string(),
            token,
            settings,
        })
    }

    pub fn remove_relay_runner(
        &self,
        id: &str,
        name: &str,
    ) -> Result<vk_hub_proto::gitlab::Command> {
        self.call(Call::RemoveRelayRunner {
            id: id.to_string(),
            name: name.to_string(),
        })
    }

    pub fn update_relay(&self, id: &str, release: &str) -> Result<vk_hub_proto::gitlab::Command> {
        self.call(Call::UpdateRelay {
            id: id.to_string(),
            release: release.to_string(),
        })
    }

    /// Whether there was one.
    pub fn remove_gitlab(&self, name: &str) -> Result<bool> {
        self.call(Call::RemoveGitlab {
            name: name.to_string(),
        })
    }

    pub fn token_keys(&self) -> Result<Vec<crate::store::TokenKeyRow>> {
        self.call(Call::ListTokenKeys)
    }

    pub fn rotate_token_keys(&self) -> Result<crate::store::TokenKeyRow> {
        self.call(Call::RotateTokenKeys)
    }

    pub fn list_registries(&self) -> Result<Vec<RegistryView>> {
        self.call(Call::ListRegistries)
    }

    pub fn show_registry(
        &self,
        id: &str,
    ) -> Result<Option<(RegistryView, Vec<crate::store::RegistryCommandRow>)>> {
        self.call(Call::ShowRegistry { id: id.to_string() })
    }

    /// Whether there was such a registry to remove.
    pub fn remove_registry(&self, id: &str) -> Result<bool> {
        self.call(Call::RemoveRegistry { id: id.to_string() })
    }

    pub fn set_registry_read_only(
        &self,
        id: &str,
        read_only: Option<bool>,
    ) -> Result<Option<RegistryDesired>> {
        self.call(Call::SetRegistryReadOnly {
            id: id.to_string(),
            read_only,
        })
    }

    pub fn set_registry_gc(
        &self,
        id: &str,
        gc: Option<GcPolicy>,
    ) -> Result<Option<RegistryDesired>> {
        self.call(Call::SetRegistryGc {
            id: id.to_string(),
            gc,
        })
    }

    pub fn set_registry_flat(
        &self,
        id: &str,
        edit: crate::store::FlatEdit,
    ) -> Result<Option<RegistryDesired>> {
        self.call(Call::SetRegistryFlat {
            id: id.to_string(),
            edit,
        })
    }

    pub fn registry_gc(
        &self,
        id: &str,
        retention_days: u64,
        grace_days: u64,
        dry_run: bool,
    ) -> Result<RegistryCommand> {
        self.call(Call::RegistryGc {
            id: id.to_string(),
            retention_days,
            grace_days,
            dry_run,
        })
    }

    pub fn delete_from_registry(
        &self,
        id: &str,
        what: crate::registries::Deletion,
    ) -> Result<RegistryCommand> {
        self.call(Call::DeleteFromRegistry {
            id: id.to_string(),
            what,
        })
    }

    pub fn update_registry(&self, id: &str, release: &str) -> Result<RegistryCommand> {
        self.call(Call::UpdateRegistry {
            id: id.to_string(),
            release: release.to_string(),
        })
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeView>> {
        self.call(Call::ListNodes)
    }

    pub fn workloads(&self, node: Option<&str>) -> Result<Vec<ops::NodeWorkloads>> {
        self.call(Call::Workloads {
            node: node.map(str::to_string),
        })
    }

    pub fn settings(&self) -> Result<crate::store::SettingsLayers> {
        self.call(Call::ShowSettings)
    }

    /// Whether it changed.
    pub fn set_setting(
        &self,
        node: Option<&str>,
        key: &str,
        value: Option<serde_json::Value>,
    ) -> Result<bool> {
        self.call(Call::SetSetting {
            node: node.map(str::to_string),
            key: key.to_string(),
            value,
        })
    }

    /// Whether there was such a node to remove.
    pub fn remove_node(&self, id: &str) -> Result<bool> {
        self.call(Call::RemoveNode { id: id.to_string() })
    }

    /// The new desired state, or `None` when it was already so.
    pub fn set_ceiling(&self, id: &str, ceiling: Option<u32>) -> Result<Option<DesiredState>> {
        self.call(Call::SetCeiling {
            id: id.to_string(),
            ceiling,
        })
    }

    /// The new desired state, or `None` when it was already so.
    pub fn set_acquisition(
        &self,
        id: &str,
        acquisition: Acquisition,
    ) -> Result<Option<DesiredState>> {
        self.call(Call::SetAcquisition {
            id: id.to_string(),
            acquisition,
        })
    }

    pub fn command(&self, id: &str, operation: Operation) -> Result<Command> {
        self.call(Call::Command {
            id: id.to_string(),
            operation,
        })
    }

    pub fn update_node(&self, id: &str, release: &str, force: bool) -> Result<Command> {
        self.call(Call::UpdateNode {
            id: id.to_string(),
            release: release.to_string(),
            force,
        })
    }

    pub fn add_release(
        &self,
        path: &Path,
        version: &str,
        signature: Option<String>,
        program: Option<&str>,
    ) -> Result<Release> {
        self.call(Call::AddRelease {
            path: path.to_path_buf(),
            version: version.to_string(),
            signature,
            program: program.map(str::to_string),
        })
    }

    /// Fetch `version`'s `program`, `None` for the latest release's, waiting until it is held.
    pub fn fetch_release(&self, program: Program, version: Option<&str>) -> Result<Release> {
        let version = version.map(str::to_string);
        self.call(match program {
            // The operation every hub knows.
            Program::Vk => Call::FetchRelease { version },
            _ => Call::FetchProgramRelease { version, program },
        })
    }

    /// The latest release the hub's repository publishes.
    pub fn latest_release(&self) -> Result<String> {
        self.call(Call::LatestRelease)
    }

    pub fn releases(&self) -> Result<Vec<Release>> {
        self.call(Call::ListReleases)
    }

    /// The release removed, or `None` when another removal took it first. A prefix naming no
    /// release is an error.
    pub fn remove_release(&self, release: &str) -> Result<Option<Release>> {
        self.call(Call::RemoveRelease {
            release: release.to_string(),
        })
    }

    /// The target and where each node stands against it; `None` when none is set.
    pub fn target(&self) -> Result<Option<ops::TargetView>> {
        self.call(Call::ShowTarget)
    }

    pub fn set_target(&self, release: &str) -> Result<ops::TargetSet> {
        self.call(Call::SetTarget {
            release: release.to_string(),
        })
    }

    /// The target cleared, or `None` when none was set.
    pub fn clear_target(&self) -> Result<Option<TargetRow>> {
        self.call(Call::ClearTarget)
    }

    /// The nodes let be tried again, and whether a hold was lifted.
    pub fn retry_target(&self, node: Option<&str>) -> Result<(Vec<String>, bool)> {
        self.call(Call::RetryTarget {
            node: node.map(str::to_string),
        })
    }

    pub fn add_tools(&self, path: &Path, version: &str) -> Result<Tools> {
        self.call(Call::AddTools {
            path: path.to_path_buf(),
            version: version.to_string(),
        })
    }

    pub fn add_medium(&self, path: &Path, request: crate::media::Request) -> Result<Medium> {
        use std::os::unix::ffi::OsStrExt;
        self.call(Call::AddMedium {
            path: path.as_os_str().as_bytes().to_vec(),
            request,
        })
    }

    pub fn media(&self) -> Result<Vec<MediumSummary>> {
        self.call(Call::ListMedia)
    }

    pub fn medium(&self, medium: &str) -> Result<Medium> {
        self.call(Call::ShowMedium {
            medium: medium.to_string(),
        })
    }

    pub fn edit_medium(&self, medium: &str, edit: crate::store::MediumEdit) -> Result<Medium> {
        self.call(Call::EditMedium {
            medium: medium.to_string(),
            edit,
        })
    }

    /// Whether the approval changed.
    pub fn approve_medium(&self, medium: &str, approve: bool) -> Result<bool> {
        self.call(Call::ApproveMedium {
            medium: medium.to_string(),
            approve,
        })
    }

    /// The medium removed, or `None` when another removal took it first.
    pub fn remove_medium(&self, medium: &str) -> Result<Option<Medium>> {
        self.call(Call::RemoveMedium {
            medium: medium.to_string(),
        })
    }

    pub fn rename_medium(&self, medium: &str, name: &str) -> Result<Medium> {
        self.call(Call::RenameMedium {
            medium: medium.to_string(),
            name: name.to_string(),
        })
    }

    pub fn tools(&self) -> Result<Vec<Tools>> {
        self.call(Call::ListTools)
    }

    /// The definition removed, or `None` when another removal took it first. A prefix naming
    /// none is an error.
    pub fn remove_tools(&self, tools: &str) -> Result<Option<Tools>> {
        self.call(Call::RemoveTools {
            tools: tools.to_string(),
        })
    }

    /// Have node `id`, or with `None` every node that can and needs to, build `tools`, or
    /// with `None` those the hub's `tools` setting keeps each on.
    pub fn node_tools(
        &self,
        id: Option<&str>,
        tools: Option<&str>,
    ) -> Result<Vec<ops::ToolsIssued>> {
        self.call(Call::NodeTools {
            id: id.map(str::to_string),
            tools: tools.map(str::to_string),
        })
    }

    pub fn create_rollout(&self, plan: ops::RolloutPlan) -> Result<Rollout> {
        self.call(Call::CreateRollout { plan })
    }

    /// Newest first.
    pub fn rollouts(&self) -> Result<Vec<Rollout>> {
        self.call(Call::ListRollouts)
    }

    /// The rollout as it now is.
    pub fn steer_rollout(&self, id: &str, action: RolloutAction) -> Result<Rollout> {
        self.call(Call::SteerRollout {
            id: id.to_string(),
            action,
        })
    }

    /// Return the rollout as it was before deletion.
    pub fn delete_rollout(&self, id: &str) -> Result<Rollout> {
        self.call(Call::DeleteRollout { id: id.to_string() })
    }

    pub fn preview_fleet_update(&self) -> Result<crate::fleet_update::Preview> {
        self.call(Call::PreviewFleetUpdate)
    }

    pub fn start_fleet_update(&self, version: &str) -> Result<crate::fleet_update::FleetUpdate> {
        self.call(Call::StartFleetUpdate {
            version: version.to_string(),
        })
    }

    /// Summaries: the plan holding updates comes first, followed by the rest, newest first.
    pub fn fleet_updates(&self) -> Result<Vec<crate::fleet_update::Summary>> {
        self.call(Call::ListFleetUpdates)
    }

    /// The plan holding updates, or else the latest.
    pub fn fleet_update(&self) -> Result<Option<crate::fleet_update::FleetUpdate>> {
        self.call(Call::CurrentFleetUpdate)
    }

    /// Return the plan after applying the action.
    pub fn steer_fleet_update(
        &self,
        id: Option<&str>,
        action: crate::fleet_update::Action,
    ) -> Result<crate::fleet_update::FleetUpdate> {
        self.call(Call::SteerFleetUpdate {
            id: id.map(str::to_string),
            action,
        })
    }

    /// Oldest first.
    pub fn audit(&self, node: Option<&str>, limit: usize) -> Result<Vec<AuditRow>> {
        self.call(Call::Audit {
            node: node.map(str::to_string),
            limit,
        })
    }

    pub fn ui_login(&self, role: Role, ttl: Duration) -> Result<LoginLink> {
        self.call(Call::UiLogin {
            role,
            ttl_secs: ttl.as_secs(),
        })
    }

    pub fn ui_sessions(&self) -> Result<Vec<UiSession>> {
        self.call(Call::UiSessions)
    }

    /// How many sessions ended.
    pub fn ui_logout(&self, id: Option<&str>) -> Result<usize> {
        self.call(Call::UiLogout {
            id: id.map(str::to_string),
        })
    }

    pub fn accounts(&self) -> Result<Accounts> {
        self.call(Call::ListAccounts)
    }

    pub fn grant_account(&self, email: &str, role: Role) -> Result<AccountOutcome> {
        self.call(Call::GrantAccount {
            email: email.to_string(),
            role,
        })
    }

    pub fn revoke_account(&self, email: &str) -> Result<AccountOutcome> {
        self.call(Call::RevokeAccount {
            email: email.to_string(),
        })
    }

    /// Whether the pools changed and which runner lanes lost their last matching node.
    /// Earlier hubs return only the change flag.
    pub fn set_pools(&self, id: &str, pools: Vec<String>) -> Result<ops::PoolsChange> {
        pools_change(self.call(Call::SetPools {
            id: id.to_string(),
            pools,
        })?)
    }

    pub fn create_key(&self, name: &str, policy: KeyPolicy, ttl: Duration) -> Result<CreatedKey> {
        self.call(Call::CreateKey {
            name: name.to_string(),
            policy,
            ttl_secs: ttl.as_secs(),
        })
    }

    /// Oldest first.
    pub fn keys(&self) -> Result<Vec<KeyRow>> {
        self.call(Call::ListKeys)
    }

    /// Whether anything was revoked or removed.
    pub fn revoke_key(&self, name: &str) -> Result<bool> {
        self.call(Call::RevokeKey {
            name: name.to_string(),
        })
    }

    /// Newest first.
    pub fn jobs(&self, limit: usize, events: bool) -> Result<Vec<(String, JobRow)>> {
        self.call(Call::ListJobs { limit, events })
    }

    /// Job `id`'s record and, for a failed job, the end of its output; `None` for a job not in
    /// the history.
    pub fn job(&self, id: &str) -> Result<Option<(JobRow, Option<Vec<u8>>)>> {
        let call = Call::ShowJob { id: id.to_string() };
        let Some(detail) = self.call::<Option<JobDetail>>(call)? else {
            return Ok(None);
        };
        let output = match detail.output {
            Some(b64) => {
                Some(vk_hub_proto::from_base64(&b64).context("the job's output is not base64")?)
            }
            None => None,
        };
        Ok(Some((detail.row, output)))
    }

    fn call<T: DeserializeOwned>(&self, call: Call) -> Result<T> {
        let timeout = match call {
            // An update copies, hashes and checks the release before it answers.
            Call::AddRelease { .. } | Call::AddTools { .. } | Call::UpdateHub { .. } => ADD_TIMEOUT,
            Call::AddMedium { .. } => MEDIA_WAIT,
            Call::RenameMedium { .. } => RENAME_WAIT,
            Call::FetchRelease { .. } | Call::FetchProgramRelease { .. } => FETCH_WAIT,
            Call::LatestRelease => CHECK_WAIT,
            _ => IO_TIMEOUT,
        };
        let request = serde_json::to_vec(&Envelope {
            v: PROTOCOL_VERSION,
            call,
        })
        .context("encoding an admin request")?;
        let mut stream = std::os::unix::net::UnixStream::connect(&self.path)
            .with_context(|| format!("connecting to {}", self.path.display()))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        stream
            .write_all(&request)
            .context("sending an admin request")?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .context("finishing an admin request")?;
        let mut body = Vec::new();
        (&mut stream)
            .take(MAX_REPLY + 1)
            .read_to_end(&mut body)
            .context("reading the admin reply")?;
        if body.len() as u64 > MAX_REPLY {
            bail!("the admin reply exceeded {MAX_REPLY} bytes");
        }
        match serde_json::from_slice(&body).context("parsing the admin reply")? {
            Reply::Ok(value) => Ok(value),
            Reply::Err(message) => Err(anyhow!(message)),
        }
    }
}

/// Decode [`Call::SetPools`], accepting earlier hubs' boolean change flag.
fn pools_change(reply: serde_json::Value) -> Result<ops::PoolsChange> {
    Ok(match reply {
        serde_json::Value::Bool(changed) => ops::PoolsChange {
            changed,
            ..ops::PoolsChange::default()
        },
        reply => serde_json::from_value(reply)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Db;

    /// The client accepts current and earlier pool-change responses.
    #[test]
    fn a_pool_change_s_answer_reads_from_either_hub() {
        let now = serde_json::json!({"changed": true, "lanes_without_node": ["Runner 7"]});
        assert_eq!(
            pools_change(now).unwrap(),
            ops::PoolsChange {
                changed: true,
                lanes_without_node: vec!["Runner 7".into()],
            }
        );
        assert_eq!(
            pools_change(serde_json::json!(false)).unwrap(),
            ops::PoolsChange::default()
        );
        let earlier = pools_change(serde_json::json!(true)).unwrap();
        assert!(earlier.changed && earlier.lanes_without_node.is_empty());
        assert!(pools_change(serde_json::json!("yes")).is_err());
    }

    #[test]
    fn an_upload_path_crosses_whole() {
        use std::os::unix::ffi::OsStrExt;
        let raw = b"/isos/caf\xe9.iso".to_vec();
        let call = Call::AddMedium {
            path: raw.clone(),
            request: crate::media::Request::default(),
        };
        let json = serde_json::to_vec(&call).unwrap();
        let Call::AddMedium { path, .. } = serde_json::from_slice(&json).unwrap() else {
            panic!("not an upload");
        };
        assert_eq!(path_of(path).as_os_str().as_bytes(), raw);
    }

    /// A rename reaches registries, so it is served on the runtime, not a blocking thread.
    #[test]
    fn a_rename_is_served_on_its_own_path() {
        let call = Envelope {
            v: PROTOCOL_VERSION,
            call: Call::RenameMedium {
                medium: "d0ef4502".into(),
                name: "eval.iso".into(),
            },
        };
        let Some(Call::RenameMedium { medium, name }) =
            fetch_call(&serde_json::to_vec(&call).unwrap())
        else {
            panic!("not served as a rename");
        };
        assert_eq!((medium.as_str(), name.as_str()), ("d0ef4502", "eval.iso"));
        assert!(is_long(&call.call));
    }

    /// Every medium the hub may keep lists within a reply, and the largest shows within one.
    #[test]
    fn media_fit_a_reply() {
        use crate::store::{Location, MediumInfo, MediumRow};
        let line = "\\".repeat(256);
        let text = "\\".repeat(8 * 1024);
        let location = |i: usize| Location {
            registry: format!("{i:032x}"),
            under: Some("a/".repeat(127) + "a"),
            name: "a".repeat(128),
            manifest: format!("sha256:{}", "0".repeat(64)),
            at: u64::MAX,
            by: "\\".repeat(256),
        };
        let medium = |i: usize| Medium {
            sha256: format!("{i:064x}"),
            approved: true,
            row: MediumRow {
                file_name: "a".repeat(128),
                size: u64::MAX,
                volume_label: Some(line.clone()),
                added_at: u64::MAX,
                added_by: line.clone(),
                edited_at: Some(u64::MAX),
                edited_by: Some(line.clone()),
                info: MediumInfo {
                    sources: vec![format!("https://h/{}", "\\".repeat(2038)); 8],
                    product: line.clone(),
                    edition: line.clone(),
                    version: line.clone(),
                    build: line.clone(),
                    language: line.clone(),
                    arch: line.clone(),
                    license_terms: text.clone(),
                    renewal: text.clone(),
                    notes: text.clone(),
                    ..MediumInfo::default()
                },
                locations: (0..crate::store::MAX_LOCATIONS).map(location).collect(),
            },
        };
        let one = serde_json::to_vec(&medium(0)).unwrap().len();
        assert!(one <= MAX_REPLY_VALUE, "{one}");
        // And its description is a request the hub reads.
        let edit = Envelope {
            v: PROTOCOL_VERSION,
            call: Call::EditMedium {
                medium: "0".repeat(64),
                edit: {
                    let i = medium(0).row.info;
                    crate::store::MediumEdit {
                        sources: Some(i.sources),
                        product: Some(i.product),
                        edition: Some(i.edition),
                        version: Some(i.version),
                        build: Some(i.build),
                        language: Some(i.language),
                        arch: Some(i.arch),
                        license_terms: Some(i.license_terms),
                        renewal: Some(i.renewal),
                        notes: Some(i.notes),
                        ..crate::store::MediumEdit::default()
                    }
                },
            },
        };
        let edit = serde_json::to_vec(&edit).unwrap().len() as u64;
        assert!(edit <= MAX_REQUEST, "{edit}");
        let all: Vec<MediumSummary> = (0..crate::store::MAX_MEDIA)
            .map(|i| MediumSummary::from(medium(i)))
            .collect();
        let all = serde_json::to_vec(&all).unwrap().len();
        assert!(all <= MAX_REPLY_VALUE, "{all}");
    }

    /// Completed plans contribute only summaries to the list and no members to the current plan.
    #[test]
    fn fleet_update_replies_fit_whatever_the_history() {
        let db = Db::open_memory().unwrap();
        let plan = |state: &str, created_at: u64, nodes: usize| {
            let member = |i: usize| {
                serde_json::json!({
                    "id": format!("{i:064x}"), "hostname": "h".repeat(200), "from": "0.1.0",
                    "status": {"status": "pending"},
                })
            };
            serde_json::to_vec(&serde_json::json!({
                "format": crate::fleet_update::FORMAT, "version": "0.2.0",
                "created_at": created_at, "created_by": "uid 0", "releases": {},
                "state": {"state": state}, "phase": "nodes", "phase_since": created_at,
                "hub": {"id": "hub", "hostname": "this hub", "status": {"status": "pending"}},
                "nodes": (0..nodes).map(member).collect::<Vec<_>>(),
            }))
            .unwrap()
        };
        let done = plan("done", 2, 1000);
        for i in 0..60 {
            db.insert_raw_fleet_update(&format!("{i:032x}"), &done);
        }
        db.insert_raw_fleet_update(&"f".repeat(32), &plan("running", 1, 10));
        let hub = Hub::new(Arc::new(db), None);
        let all = fleet_updates(&hub).unwrap();
        assert_eq!(all.len(), 61);
        assert_eq!(all[0].id, "f".repeat(32));
        let bytes = serde_json::to_vec(&all).unwrap().len();
        assert!(bytes <= MAX_REPLY_VALUE, "{bytes}");
        let current = crate::fleet_update::current(&hub).unwrap().unwrap();
        assert_eq!(current.id, "f".repeat(32));
        assert_eq!(current.row.nodes.len(), 10);
    }

    /// A plan too large for a reply comes with its failed members and counts of those left out.
    #[test]
    fn a_large_current_fleet_update_fits_a_reply() {
        let db = Db::open_memory().unwrap();
        let total = 70_000;
        let nodes: Vec<_> = (0..total)
            .map(|i| {
                let status = if i == total - 1 {
                    serde_json::json!({"status": "failed", "reason": "offline", "at": 1})
                } else {
                    serde_json::json!({"status": "pending"})
                };
                serde_json::json!({
                    "id": format!("{i:064x}"), "hostname": "h".repeat(200), "from": "0.1.0",
                    "status": status,
                })
            })
            .collect();
        let plan = serde_json::json!({
            "format": crate::fleet_update::FORMAT, "version": "0.2.0", "created_at": 1,
            "created_by": "uid 0", "releases": {}, "state": {"state": "running"},
            "phase": "nodes", "phase_since": 1,
            "hub": {"id": "hub", "hostname": "this hub", "status": {"status": "pending"}},
            "nodes": nodes,
        });
        db.insert_raw_fleet_update(&"f".repeat(32), &serde_json::to_vec(&plan).unwrap());
        let hub = Hub::new(Arc::new(db), None);
        let reply = dispatch(br#"{"v":1,"call":{"op":"current-fleet-update"}}"#, &hub, 0).unwrap();
        let bytes = serde_json::to_vec(&reply).unwrap().len();
        assert!(bytes <= MAX_REPLY_VALUE, "{bytes}");
        let f: crate::fleet_update::FleetUpdate = serde_json::from_value(reply).unwrap();
        let kept = f.row.nodes.len();
        assert!(kept > 0 && kept < total, "{kept}");
        let failed = format!("{:064x}", total - 1);
        assert!(f.row.nodes.iter().any(|m| m.id == failed));
        let omitted: usize = f.omitted.iter().map(|o| o.count).sum();
        assert_eq!(kept + omitted, total);
        let text = crate::fleet_update::render(&f, 2);
        assert!(
            text.contains(&format!("and {omitted} more: {omitted} pending")),
            "{}",
            text.lines().last().unwrap_or_default()
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-hub-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A call that may run for minutes is refused, with why, while the hub updates itself; a
    /// short one is served.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_call_is_refused_while_the_hub_updates_itself() {
        let dir = scratch("admin-long");
        let path = dir.join("admin.sock");
        let hub = Arc::new(Hub::new(Arc::new(Db::open_memory().unwrap()), None));
        tokio::spawn(serve(bind(&path).unwrap(), hub.clone()));
        hub.handover.hold_long_calls().unwrap();
        let client = Client::connect(&path).unwrap();
        let (added, nodes) = tokio::task::spawn_blocking(move || {
            (
                client.add_release(Path::new("/nonexistent"), "1.0.0", None, None),
                client.list_nodes(),
            )
        })
        .await
        .unwrap();
        let refused = added.unwrap_err();
        assert!(
            format!("{refused:#}").contains("updating itself"),
            "{refused:#}"
        );
        nodes.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tokens_and_nodes_are_served_over_the_socket() {
        let dir = scratch("admin");
        let path = dir.join("admin.sock");
        let hub = Arc::new(Hub::new(Arc::new(Db::open_memory().unwrap()), None));
        tokio::spawn(serve(bind(&path).unwrap(), hub.clone()));
        let client = Client::connect(&path).unwrap();
        let created = tokio::task::spawn_blocking(move || {
            client
                .create_token_for(TokenKind::Node, Duration::from_secs(60))
                .unwrap()
        })
        .await
        .unwrap();
        assert!(created.expires_at > crate::now_secs());
        hub.db
            .enroll(&created.token, "aa", "ci-1", "peer p", crate::now_secs())
            .unwrap();
        let client = Client::connect(&path).unwrap();
        let touched = hub.subscribe_touched();
        let (nodes, refused, removed) = tokio::task::spawn_blocking(move || {
            let nodes = client.list_nodes().unwrap();
            let refused = client
                .create_token_for(TokenKind::Node, Duration::ZERO)
                .unwrap_err();
            let id = nodes[0].id.clone();
            let removed = (
                client.remove_node(&id).unwrap(),
                client.remove_node(&id).unwrap(),
                client.list_nodes().unwrap().len(),
            );
            (nodes, refused, removed)
        })
        .await
        .unwrap();
        assert_eq!(removed, (true, false, 0));
        // A removal touches the hub, which pages beyond the node's row follow.
        assert!(touched.has_changed().unwrap());
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].hostname, "ci-1");
        assert!(!nodes[0].connected);
        assert!(format!("{refused:#}").contains("lifetime"), "{refused:#}");
        let events: Vec<String> = hub
            .db
            .audits(Some(&nodes[0].id), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events[1].ends_with(&format!("removed node {}", nodes[0].id)));
        let all = hub.db.audits(None, 10).unwrap();
        assert!(
            all[0]
                .event
                .ends_with("issued an enrollment token valid for 60s"),
            "{all:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn binding_refuses_a_live_hub_and_a_non_socket_and_replaces_a_stale_socket() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("bind");
        let path = dir.join("admin.sock");
        let live = bind(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(bind(&path).is_err());
        drop(live);
        // The listener is gone and the socket file stays: a stale one, replaced — once a child
        // another test forked meanwhile has exec'd, closing the copy of the socket it got.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut again = bind(&path);
        while again.is_err() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            again = bind(&path);
        }
        let _again = again.unwrap();
        let file = dir.join("not-a-socket");
        std::fs::write(&file, b"keep").unwrap();
        assert!(bind(&file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A fetch of another program than `vk` is an operation of its own, which a hub from
    /// before it refuses rather than fetching `vk`; one of `vk` is the operation every hub knows.
    #[test]
    fn a_fetch_of_another_program_is_an_operation_of_its_own() {
        let vk = serde_json::to_value(Call::FetchRelease { version: None }).unwrap();
        assert_eq!(
            vk,
            serde_json::json!({"op": "fetch-release", "version": null})
        );
        let registry = serde_json::to_value(Call::FetchProgramRelease {
            version: Some("0.90.0".into()),
            program: Program::Registry,
        })
        .unwrap();
        assert_eq!(
            registry,
            serde_json::json!({"op": "fetch-program-release", "version": "0.90.0", "program": "vk-registry"})
        );
    }

    /// The tools calls, as the CLI sends them: added from a directory, issued to one node and
    /// to every node, listed, and removed once nothing is left to build, each audited as the
    /// caller.
    #[test]
    fn tools_calls_are_served_and_audited_as_the_caller() {
        let dir = scratch("tools");
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None).with_tools(dir.join("held"));
        let ctx = dir.join("ctx");
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("Dockerfile"), "FROM scratch AS tools\n").unwrap();
        let (token, _) = hub
            .db
            .create_token(Duration::from_secs(60), "uid 0", 0)
            .unwrap();
        let crate::store::Enrollment::Enrolled { node_id: id } =
            hub.db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let call = |call: serde_json::Value| {
            dispatch(
                serde_json::json!({"v": 1, "call": call})
                    .to_string()
                    .as_bytes(),
                &hub,
                7,
            )
        };
        let added: Tools = serde_json::from_value(
            call(serde_json::json!({"op": "add-tools", "path": ctx, "version": "2026.10"}))
                .unwrap(),
        )
        .unwrap();
        let listed: Vec<Tools> =
            serde_json::from_value(call(serde_json::json!({"op": "list-tools"})).unwrap()).unwrap();
        assert_eq!(listed, std::slice::from_ref(&added));
        let prefix = &added.sha256[..8];
        let one: Vec<ops::ToolsIssued> = serde_json::from_value(
            call(serde_json::json!({"op": "node-tools", "id": id, "tools": prefix})).unwrap(),
        )
        .unwrap();
        assert_eq!((one.len(), one[0].hostname.as_str()), (1, "h"));
        assert!(one[0].command.is_some());
        let all: Vec<ops::ToolsIssued> = serde_json::from_value(
            call(serde_json::json!({"op": "node-tools", "id": null, "tools": prefix})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            all[0].skipped.as_deref(),
            Some("is building these tools already")
        );
        let err = call(serde_json::json!({"op": "remove-tools", "tools": prefix})).unwrap_err();
        assert!(format!("{err:#}").contains("still has to build"), "{err:#}");
        let events: Vec<String> = hub
            .db
            .audits(None, 10)
            .unwrap()
            .into_iter()
            .map(|a| format!("{} {}", a.actor, a.event))
            .collect();
        let short = crate::store::short(&added.sha256);
        for want in [
            format!("uid 7 uid 7 added tools {short} as version 2026.10 (1 file)"),
            format!("uid 7 uid 7 issued tools 2026.10 ({short})"),
        ] {
            assert!(
                events.iter().any(|e| e.starts_with(&want)),
                "{want}: {events:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_capacity_policy_is_read_and_replaced_against_its_digest() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let call =
            |call: String| dispatch(format!(r#"{{"v":1,"call":{call}}}"#).as_bytes(), &hub, 0);
        let shown: crate::policy::Policy =
            serde_json::from_value(call(r#"{"op":"get-capacity-policy"}"#.into()).unwrap())
                .unwrap();
        let expected = shown.digest().unwrap();
        let mut policy = shown.clone();
        policy.probe_limit = 3;
        let set = |policy: &crate::policy::Policy, expected: &str| {
            call(
                serde_json::json!({"op": "set-capacity-policy", "policy": policy, "expected": expected})
                    .to_string(),
            )
        };
        assert_eq!(set(&policy, &expected).unwrap(), true);
        assert_eq!(
            set(&policy, &policy.digest().unwrap()).unwrap(),
            false,
            "the same policy again changes nothing"
        );
        let err = set(&shown, &expected).unwrap_err();
        assert!(format!("{err:#}").contains("changed since"), "{err:#}");
        let err =
            call(r#"{"op":"set-capacity-policy","policy":{"probe_limt":1},"expected":""}"#.into())
                .unwrap_err();
        assert!(format!("{err:#}").contains("probe_limt"), "{err:#}");
        let now: crate::policy::Policy =
            serde_json::from_value(call(r#"{"op":"get-capacity-policy"}"#.into()).unwrap())
                .unwrap();
        assert_eq!(now, policy);
    }

    #[test]
    fn a_version_mismatch_says_so() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let err = dispatch(br#"{"v":99,"call":{"op":"ui-sessions"}}"#, &hub, 0).unwrap_err();
        assert!(format!("{err:#}").contains("v99"), "{err:#}");
        let err = dispatch(br#"{"v":1,"call":{"op":"format-disks"}}"#, &hub, 0).unwrap_err();
        assert!(format!("{err:#}").contains("older"), "{err:#}");
    }

    #[test]
    fn steering_calls_are_served_and_a_zero_ceiling_refused() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let (token, _) = hub
            .db
            .create_token(Duration::from_secs(60), "uid 0", 0)
            .unwrap();
        let crate::store::Enrollment::Enrolled { node_id: id } =
            hub.db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let call =
            |call: String| dispatch(format!(r#"{{"v":1,"call":{call}}}"#).as_bytes(), &hub, 7);
        let err = call(format!(r#"{{"op":"set-ceiling","id":"{id}","ceiling":0}}"#)).unwrap_err();
        assert!(format!("{err:#}").contains("stop acquisition"), "{err:#}");
        let set: Option<DesiredState> = serde_json::from_value(
            call(format!(
                r#"{{"op":"set-acquisition","id":"{id}","acquisition":"stop"}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(set.map(|d| d.generation), Some(1));
        let issued: Command = serde_json::from_value(
            call(format!(
                r#"{{"op":"command","id":"{id}","operation":{{"kind":"drain"}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(issued.op, Operation::Drain);
        let reset: Command = serde_json::from_value(
            call(format!(
                r#"{{"op":"command","id":"{id}","operation":{{"kind":"reset","images":true}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(reset.op, Operation::Reset { images: true });
        // An update goes through a release the hub holds, never a version and digest the
        // caller made up.
        let err = call(format!(
            r#"{{"op":"command","id":"{id}","operation":{{"kind":"update","version":"1","sha256":"ab","size":1}}}}"#
        ))
        .unwrap_err();
        assert!(format!("{err:#}").contains("names a release"), "{err:#}");
        let err = call(format!(
            r#"{{"op":"update-node","id":"{id}","release":"abababab","force":false}}"#
        ))
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("no release abababab"),
            "{err:#}"
        );
        let lines: Vec<AuditRow> = serde_json::from_value(
            call(format!(r#"{{"op":"audit","node":"{id}","limit":2}}"#)).unwrap(),
        )
        .unwrap();
        let events: Vec<&str> = lines.iter().map(|r| r.event.as_str()).collect();
        assert_eq!(
            events,
            [
                &format!("uid 7 issued drain (command {})", issued.id),
                &format!("uid 7 issued reset, images included (command {})", reset.id)
            ]
        );
    }

    /// A rollout is deleted over the socket by a prefix of its ID, audited as the caller's,
    /// once it has ended; one still running is refused.
    #[test]
    fn an_ended_rollout_is_deleted_over_the_socket() {
        use crate::rollout::{RolloutRow, RolloutState};
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let release = crate::store::ReleaseRow {
            version: "0.85.0".into(),
            size: 1,
            signature: None,
            program: None,
            added_at: 1,
            added_by: "uid 0".into(),
        };
        hub.db
            .add_release(&"ab".repeat(32), &release, "uid 0")
            .unwrap();
        let row = |state| RolloutRow {
            release: "ab".repeat(32),
            version: "0.85.0".into(),
            created_at: 1,
            created_by: "uid 0".into(),
            batch: 1,
            canary_per_profile: false,
            max_failures: 0,
            node_timeout_secs: 600,
            drain_timeout_secs: 600,
            force: false,
            state,
            failures: 0,
            nodes: Vec::new(),
        };
        let (running, done) = ("cd".repeat(16), "ef".repeat(16));
        hub.db
            .create_rollout(&done, &row(RolloutState::Done), "uid 0")
            .unwrap();
        hub.db
            .create_rollout(&running, &row(RolloutState::Running), "uid 0")
            .unwrap();
        let call = |call: serde_json::Value| {
            dispatch(
                serde_json::json!({"v": 1, "call": call})
                    .to_string()
                    .as_bytes(),
                &hub,
                7,
            )
        };
        let err = call(serde_json::json!({"op": "delete-rollout", "id": "cdcd"})).unwrap_err();
        assert!(
            format!("{err:#}").contains("rollout cdcdcdcd is running; abort it"),
            "{err:#}"
        );
        let deleted: Rollout = serde_json::from_value(
            call(serde_json::json!({"op": "delete-rollout", "id": "efef"})).unwrap(),
        )
        .unwrap();
        assert_eq!(deleted.id, done);
        assert!(hub.db.rollout(&done).unwrap().is_none());
        assert!(hub.db.rollout(&running).unwrap().is_some());
        let err = call(serde_json::json!({"op": "delete-rollout", "id": "efef"})).unwrap_err();
        assert!(format!("{err:#}").contains("no rollout efef"), "{err:#}");
        let last = hub.db.audits(None, 1).unwrap().remove(0);
        assert_eq!(
            (last.actor.as_str(), last.event.as_str()),
            ("uid 7", "uid 7 deleted rollout efefefef of vk 0.85.0")
        );
    }

    /// Grants are made and revoked over the socket as the peer's uid, by address normalized,
    /// or `*`, which is only ever a viewer.
    #[test]
    fn accounts_are_granted_listed_and_revoked() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None).with_oidc();
        let call =
            |call: &str| dispatch(format!(r#"{{"v":1,"call":{call}}}"#).as_bytes(), &hub, 1000);
        let outcome = |v| serde_json::from_value::<AccountOutcome>(v).unwrap();
        let granted = outcome(
            call(r#"{"op":"grant-account","email":"Bob@Example.com","role":"operator"}"#).unwrap(),
        );
        assert_eq!(granted.email, "bob@example.com");
        assert!(granted.oidc);
        outcome(call(r#"{"op":"grant-account","email":"*","role":"viewer"}"#).unwrap());
        for bad in [
            r#"{"op":"grant-account","email":"bob","role":"viewer"}"#,
            r#"{"op":"grant-account","email":"*","role":"operator"}"#,
        ] {
            assert!(call(bad).is_err(), "{bad}");
        }

        let listed: Accounts =
            serde_json::from_value(call(r#"{"op":"list-accounts"}"#).unwrap()).unwrap();
        assert!(listed.oidc);
        let rows: Vec<(&str, Role, &str)> = listed
            .accounts
            .iter()
            .map(|(e, a)| (e.as_str(), a.role, a.granted_by.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("*", Role::Viewer, "uid 1000"),
                ("bob@example.com", Role::Operator, "uid 1000"),
            ]
        );

        let revoked =
            outcome(call(r#"{"op":"revoke-account","email":"BOB@example.com"}"#).unwrap());
        assert_eq!(revoked.change.previous, Some(Role::Operator));
        let audit = hub.db.audits(None, 10).unwrap();
        assert_eq!(audit.len(), 3, "{audit:?}");
        assert!(audit.iter().all(|r| r.actor == "uid 1000"), "{audit:?}");
        assert_eq!(
            audit[2].event,
            "uid 1000 revoked bob@example.com's grant of the operator role"
        );

        // Without `[oidc]`, a grant is kept all the same, and the reply says it waits.
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let reply = dispatch(
            br#"{"v":1,"call":{"op":"grant-account","email":"a@b","role":"viewer"}}"#,
            &hub,
            0,
        )
        .unwrap();
        assert!(!outcome(reply).oidc);
        assert_eq!(hub.db.oidc_role(Some("a@b")).unwrap(), Some(Role::Viewer));
    }

    /// The listing carries the default role, and reads from a hub that predates it as none.
    #[test]
    fn the_accounts_listing_carries_the_default_role() {
        let db = Db::open_memory().unwrap();
        let hub = Hub::new(Arc::new(db.with_oidc_default_role(Role::Viewer)), None).with_oidc();
        let listed = dispatch(br#"{"v":1,"call":{"op":"list-accounts"}}"#, &hub, 0).unwrap();
        assert_eq!(listed["default_role"], "viewer");
        let listed: Accounts = serde_json::from_value(listed).unwrap();
        assert_eq!(listed.default_role, Some(Role::Viewer));
        let old: Accounts = serde_json::from_str(r#"{"oidc":true,"accounts":[]}"#).unwrap();
        assert_eq!(old.default_role, None);
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None).with_oidc();
        let listed = dispatch(br#"{"v":1,"call":{"op":"list-accounts"}}"#, &hub, 0).unwrap();
        assert!(listed.get("default_role").is_none(), "{listed}");
    }

    #[test]
    fn keys_pools_and_jobs_are_served_over_the_socket() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let call =
            |call: &str| dispatch(format!(r#"{{"v":1,"call":{call}}}"#).as_bytes(), &hub, 1000);
        let created: CreatedKey = serde_json::from_value(
            call(
                r#"{"op":"create-key","name":"gitlab","policy":{"scopes":["jobs"],"pools":["ci"],"max_envelope":null},"ttl_secs":3600}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(created.key.starts_with("vkk_"));
        assert!(
            hub.db
                .api_key(&created.key, crate::now_secs())
                .unwrap()
                .is_some()
        );
        let keys: Vec<KeyRow> =
            serde_json::from_value(call(r#"{"op":"list-keys"}"#).unwrap()).unwrap();
        assert_eq!(keys, [created.row]);
        assert_eq!(
            call(r#"{"op":"revoke-key","name":"gitlab"}"#).unwrap(),
            true
        );
        assert!(
            hub.db
                .api_key(&created.key, crate::now_secs())
                .unwrap()
                .is_none()
        );

        let (token, _) = hub
            .db
            .create_token(Duration::from_secs(60), "uid 0", 0)
            .unwrap();
        let crate::store::Enrollment::Enrolled { node_id: id } =
            hub.db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let set = format!(r#"{{"op":"set-pools","id":"{id}","pools":["ci","big"]}}"#);
        assert_eq!(
            call(&set).unwrap(),
            serde_json::json!({"changed": true, "lanes_without_node": []})
        );
        assert_eq!(
            call(&set).unwrap(),
            serde_json::json!({"changed": false, "lanes_without_node": []})
        );
        assert_eq!(hub.db.node(&id).unwrap().unwrap().pools, ["big", "ci"]);
        let bad = format!(r#"{{"op":"set-pools","id":"{id}","pools":["no pool"]}}"#);
        assert!(call(&bad).is_err());
        let jobs = call(r#"{"op":"list-jobs","limit":10}"#).unwrap();
        assert_eq!(jobs, serde_json::json!([]));
        let job = call(&format!(r#"{{"op":"show-job","id":"{id}"}}"#)).unwrap();
        assert_eq!(job, serde_json::Value::Null);
        // Not an ID: no file is looked for under it.
        let job = call(r#"{"op":"show-job","id":"../x"}"#).unwrap();
        assert_eq!(job, serde_json::Value::Null);
        let audit = hub.db.audits(None, 10).unwrap();
        let events: Vec<&str> = audit.iter().map(|r| r.event.as_str()).collect();
        assert!(
            events.contains(&"uid 1000 revoked API key gitlab"),
            "{events:?}"
        );
        assert!(
            events.contains(&format!("uid 1000 put node {id} in pools big, ci").as_str()),
            "{events:?}"
        );
    }

    #[test]
    fn egress_rules_are_set_and_resolved_over_the_socket() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let call = |c: serde_json::Value| {
            let body = serde_json::to_vec(&serde_json::json!({"v": 1, "call": c})).unwrap();
            dispatch(&body, &hub, 1000)
        };
        call(serde_json::json!({"op": "put-egress-rule", "change": {
            "name": "default", "mode": "enforce",
            "run": {"kind": "unrestricted"},
            "build": {"kind": "allow", "names": ["debian.org"], "ips": []}}}))
        .unwrap();
        call(serde_json::json!({"op": "put-egress-rule", "change": {
            "name": "wab", "subject": "gitlab gl, projects wab/**, protected", "mode": "enforce",
            "run": {"kind": "allow", "names": ["corp.example.com"], "ips": []},
            "build": {"kind": "unrestricted"}}}))
        .unwrap();
        // What a node would refuse is refused here.
        let bad = call(serde_json::json!({"op": "put-egress-rule", "change": {
            "name": "x", "subject": "*",
            "run": {"kind": "allow", "names": ["*.x"], "ips": []},
            "build": {"kind": "unrestricted"}}}));
        assert!(format!("{:#}", bad.unwrap_err()).contains("DNS suffix"));
        let resolved = |claims: serde_json::Value| {
            serde_json::from_value::<vk_hub_proto::egress::HubEgress>(
                call(serde_json::json!({"op": "resolve-egress", "claims": claims})).unwrap(),
            )
            .unwrap()
            .rules
        };
        let wab = serde_json::json!({"gitlab": "gl", "project_id": 1,
            "project_path": "wab/core", "git_ref": "main", "protected": true});
        assert_eq!(resolved(wab), ["wab"]);
        assert_eq!(resolved(serde_json::json!({})), ["default"]);
        assert!(
            call(serde_json::json!({"op": "resolve-egress",
            "claims": {"project_path": "wab/core"}}))
            .is_err()
        );
        let removed = call(serde_json::json!({"op": "remove-egress-rule", "name": "wab"}));
        assert_eq!(removed.unwrap(), true);
        let listed: crate::egress::rules::Rules =
            serde_json::from_value(call(serde_json::json!({"op": "list-egress-rules"})).unwrap())
                .unwrap();
        assert_eq!((listed.generation, listed.rules.len()), (3, 1));
    }

    #[test]
    fn subjects_are_stored_and_explained_over_the_socket() {
        let db = Db::open_memory().unwrap();
        let gl = db
            .add_gitlab("gl", "https://gitlab.example.com", "u", 1)
            .unwrap()
            .id;
        let hub = Hub::new(Arc::new(db), None);
        let call = |c: serde_json::Value| {
            let body = serde_json::to_vec(&serde_json::json!({"v": 1, "call": c})).unwrap();
            dispatch(&body, &hub, 1000)
        };
        let subject = serde_json::json!({"gitlab": gl, "project": "wab/**",
            "ref_type": "branch", "grant": [{"dir": "bastion:ci-iso/others/"}]});
        call(serde_json::json!({"op": "put-dir-subject", "name": "wab", "subject": subject}))
            .unwrap();
        // The socket enforces the generation check and the same validation as `hub.toml`.
        let stale = call(serde_json::json!({"op": "put-dir-subject", "name": "wab",
            "subject": subject, "expect": 0}));
        assert!(format!("{:#}", stale.unwrap_err()).contains("changed since"));
        let bad = serde_json::json!({"gitlab": gl, "project": 1,
            "grant": [{"dir": "bastion:../x"}]});
        let bad = call(serde_json::json!({"op": "put-dir-subject", "name": "x", "subject": bad}));
        assert!(format!("{:#}", bad.unwrap_err()).contains("bastion:../x"));
        let explained: crate::dir_subjects::Explained = serde_json::from_value(
            call(serde_json::json!({"op": "explain-dir-subjects", "probe": {
                "gitlab": "gl", "project_path": "wab/wab", "ref_type": "branch",
                "git_ref": "feature/x", "job_name": "build"}}))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(explained.generation, 1);
        assert_eq!(explained.dirs[0].dir, "bastion:ci-iso/others/");
        let unknown = call(serde_json::json!({"op": "explain-dir-subjects",
            "probe": {"gitlab": "nope"}}));
        assert!(unknown.is_err());
        let removed = call(
            serde_json::json!({"op": "remove-dir-subject", "name": "wab",
            "expect": 1}),
        );
        assert_eq!(removed.unwrap(), true);
        let listed: crate::dir_subjects::Subjects =
            serde_json::from_value(call(serde_json::json!({"op": "list-dir-subjects"})).unwrap())
                .unwrap();
        assert_eq!((listed.generation, listed.stored.len()), (2, 0));
    }

    #[test]
    fn a_sign_in_link_needs_the_web_ui_and_starts_with_its_url() {
        let call = br#"{"v":1,"call":{"op":"ui-login","role":"operator","ttl_secs":60}}"#;
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let err = dispatch(call, &hub, 0).unwrap_err();
        assert!(format!("{err:#}").contains("web UI is off"), "{err:#}");
        let hub = Hub::new(
            Arc::new(Db::open_memory().unwrap()),
            Some("http://hub.example".into()),
        );
        let link: LoginLink = serde_json::from_value(dispatch(call, &hub, 1000).unwrap()).unwrap();
        let token = link
            .url
            .strip_prefix("http://hub.example/login?t=")
            .unwrap();
        let (_, session) = hub
            .db
            .redeem_login(token, crate::now_secs())
            .unwrap()
            .unwrap();
        assert_eq!(
            (session.role, session.issued_by.as_str()),
            (Role::Operator, "uid 1000")
        );
        let listed = dispatch(br#"{"v":1,"call":{"op":"ui-sessions"}}"#, &hub, 0).unwrap();
        assert_eq!(
            serde_json::from_value::<Vec<UiSession>>(listed).unwrap(),
            [session]
        );
        let ended = dispatch(br#"{"v":1,"call":{"op":"ui-logout","id":null}}"#, &hub, 0).unwrap();
        assert_eq!(ended, 1);
    }

    /// Tokens requested without a kind by older CLIs enroll nodes.
    #[test]
    fn a_token_without_a_kind_enrolls_a_node() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let created: CreatedToken = serde_json::from_value(
            dispatch(
                br#"{"v":1,"call":{"op":"create-token","ttl_secs":60}}"#,
                &hub,
                0,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            hub.db
                .enroll(&created.token, "aa", "h", "peer p", crate::now_secs())
                .unwrap(),
            crate::store::Enrollment::Enrolled { .. }
        ));
    }

    /// The registries calls, as the CLI sends them over the socket.
    #[tokio::test(flavor = "multi_thread")]
    async fn registries_are_served_over_the_socket() {
        let dir = scratch("admin-registries");
        let path = dir.join("admin.sock");
        let hub = Arc::new(Hub::new(Arc::new(Db::open_memory().unwrap()), None));
        tokio::spawn(serve(bind(&path).unwrap(), hub.clone()));
        let client = Client::connect(&path).unwrap();
        let hub2 = hub.clone();
        tokio::task::spawn_blocking(move || {
            let created = client
                .create_token_for(TokenKind::Registry, Duration::from_secs(60))
                .unwrap();
            let crate::store::RegistryEnrollment::Enrolled { id } = hub2
                .db
                .enroll_registry(&created.token, "aa", "reg-1", "peer p", 1)
                .unwrap()
            else {
                panic!("expected an enrollment");
            };
            let listed = client.list_registries().unwrap();
            assert_eq!(
                (listed.len(), listed[0].row.hostname.as_str()),
                (1, "reg-1")
            );
            let desired = client.set_registry_read_only(&id, Some(true)).unwrap();
            assert_eq!(desired.unwrap().read_only, Some(true));
            assert_eq!(
                client.set_registry_read_only(&id, Some(true)).unwrap(),
                None
            );
            let gc = GcPolicy {
                every_secs: 86_400,
                retention_days: 30,
                grace_days: 1,
            };
            assert_eq!(
                client.set_registry_gc(&id, Some(gc)).unwrap().unwrap().gc,
                Some(gc)
            );
            // Not reported as taking flat stores: nothing to bind, and nothing to remove.
            let sccache = vk_hub_proto::registry::FlatSetting {
                prefix: "sccache".into(),
                cap: 1 << 30,
                evict_to_percent: None,
                durable: None,
            };
            let err = client
                .set_registry_flat(&id, crate::store::FlatEdit::Set(sccache))
                .unwrap_err();
            assert!(
                format!("{err:#}").contains("does not take flat stores"),
                "{err:#}"
            );
            assert_eq!(
                client
                    .set_registry_flat(
                        &id,
                        crate::store::FlatEdit::Remove {
                            prefix: "sccache".into()
                        }
                    )
                    .unwrap(),
                None
            );
            let command = client.registry_gc(&id, 7, 2, true).unwrap();
            assert!(client.update_registry(&id, "abcdabcd").is_err());
            let (view, commands) = client.show_registry(&id).unwrap().unwrap();
            assert_eq!(view.row.desired.unwrap().gc, Some(gc));
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].command, command);
            assert!(client.remove_registry(&id).unwrap());
            assert!(!client.remove_registry(&id).unwrap());
            assert!(client.show_registry(&id).unwrap().is_none());
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The relay calls, and approving the server a relay reports, as the CLI sends them.
    #[tokio::test(flavor = "multi_thread")]
    async fn relays_are_served_over_the_socket() {
        let dir = scratch("admin-relays");
        let path = dir.join("admin.sock");
        let hub = Arc::new(Hub::new(Arc::new(Db::open_memory().unwrap()), None));
        tokio::spawn(serve(bind(&path).unwrap(), hub.clone()));
        let client = Client::connect(&path).unwrap();
        let hub2 = hub.clone();
        tokio::task::spawn_blocking(move || {
            let created = client
                .create_token_for(TokenKind::Gitlab, Duration::from_secs(60))
                .unwrap();
            let crate::store::RelayEnrollment::Enrolled { id } = hub2
                .db
                .enroll_relay(&created.token, "aa", "relay-1", "peer p", 1)
                .unwrap()
            else {
                panic!("expected an enrollment");
            };
            let mut inventory = vk_hub_proto::gitlab::Inventory::default();
            inventory.server.url = "https://gl.example".into();
            hub2.db
                .record_relay(&id, crate::store::RelayWrite::Inventory(inventory), 2)
                .unwrap();
            let pending = client.pending_gitlabs().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].url, "https://gl.example");
            assert!(client.reject_gitlab("https://gl.example/").unwrap());
            assert!(client.pending_gitlabs().unwrap().is_empty());
            assert_eq!(client.rejected_gitlabs().unwrap().len(), 1);
            assert!(client.forget_gitlab("https://gl.example").unwrap());
            assert!(!client.forget_gitlab("https://gl.example").unwrap());
            let listed = client.list_relays().unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(
                listed[0].server.as_ref().unwrap().state,
                vk_hub_proto::gitlab::ServerState::Pending
            );
            client.add_gitlab("gl", "https://gl.example").unwrap();
            assert!(client.pending_gitlabs().unwrap().is_empty());
            let (shown, commands) = client.show_relay(&id).unwrap().unwrap();
            assert_eq!(shown.server.unwrap().name.as_deref(), Some("gl"));
            assert!(commands.is_empty());
            assert!(client.remove_gitlab("gl").is_err());
            let projects = vec![crate::store::ProjectRef::parse("4:acme/web").unwrap()];
            let approve = crate::store::Decision::Approve;
            assert_eq!(client.decide_projects("gl", projects, approve).unwrap(), 1);
            let listed = client.gitlab_projects(Some("gl")).unwrap();
            assert_eq!((listed[0].id, listed[0].row.path.as_str()), (4, "acme/web"));
            assert_eq!(client.forget_projects("gl", vec![4, 5]).unwrap(), 1);
            assert!(client.remove_relay(&id).unwrap());
            assert!(!client.remove_relay(&id).unwrap());
            assert!(client.show_relay(&id).unwrap().is_none());
            assert!(client.remove_gitlab("gl").unwrap());
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
