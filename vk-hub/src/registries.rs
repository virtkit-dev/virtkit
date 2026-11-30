//! Registry sessions and operations shared by the admin socket and web UI.
//! Sessions use the shared peer handshake, store inventory, heartbeats, usage and reports,
//! and send desired state and commands. See `docs/registry-hub.md`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio_tungstenite::tungstenite::Message;
use vk_hub_proto::registry::{
    Command, DesiredState, GcPolicy, HubRegistryMsg, Operation, RegistryMsg, Report,
};
use vk_hub_proto::{HubMsg, RefusalCode};

use crate::server::{Ending, Exported, HEARTBEAT, Hub, MISSED_HEARTBEATS, Reach};
use crate::session::{HANDSHAKE_STEP, Peer, PeerKind, Refusal, Ws, turn_away};
use crate::store::{
    AckStored, Expect, FlatEdit, NotEnrolled, Program, RegistryChange, RegistryCommandRow,
    RegistryRow, RegistryWrite, Release,
};
use crate::usage::{Gauges, Source, Storage};

/// A heartbeat is fresh within `window` seconds of `now` on the hub clock. A clock rollback
/// gives a future timestamp the same age as one equally far in the past.
pub(crate) fn heard_within(at: Option<u64>, now: u64, window: u64) -> bool {
    at.is_some_and(|t| now.abs_diff(t) <= window)
}

/// The gc windows `vk-hub registries gc` and `gc-schedule`, and the web UI's forms, default to.
pub const GC_RETENTION_DAYS: u64 = 7;
pub const GC_GRACE_DAYS: u64 = 1;

/// How long a command waits for its registry to take it.
pub(crate) const COMMAND_TTL: Duration = Duration::from_secs(86_400);

/// What a registry removed from the hub is told.
const REMOVED: &str = "this registry was removed from the hub";

/// Run a registry's session on `ws` to its end, logging why it ended.
pub async fn run(
    mut ws: Ws,
    hub: Arc<Hub>,
    peer: SocketAddr,
    exported: Exported,
    permit: OwnedSemaphorePermit,
) {
    let registry = match crate::session::handshake(
        &mut ws,
        &hub,
        exported,
        PeerKind::Registry,
        vk_hub_proto::registry::PROTOCOL,
    )
    .await
    {
        Ok(r) => r,
        Err(r) => return turn_away(&mut ws, peer, r).await,
    };
    let (session, ending) = hub.open_peer_session(&registry.id, crate::session::PeerKind::Registry);
    let welcomed = welcome(&mut ws, &hub, &registry, session).await;
    drop(permit);
    if let Err(r) = welcomed {
        hub.close_session(&registry.id, session);
        return turn_away(&mut ws, peer, r).await;
    }
    eprintln!(
        "vk-hub: {peer}: registry {} ({}) connected",
        registry.id, registry.hostname
    );
    hub.changed(&registry.id);
    // `/updates` shows whether each registry is connected.
    hub.touch();
    let ended = serve(&mut ws, &hub, &registry, session, &ending).await;
    hub.close_session(&registry.id, session);
    hub.changed(&registry.id);
    hub.touch();
    match ended {
        Ok(why) => eprintln!(
            "vk-hub: {peer}: registry {} disconnected: {why}",
            registry.id
        ),
        Err(e) => {
            eprintln!(
                "vk-hub: {peer}: registry {} session ended: {e:#}",
                registry.id
            );
            let _ = tokio::time::timeout(HANDSHAKE_STEP, ws.close(None)).await;
        }
    }
}

/// Record the session and welcome the registry, unless it was removed or superseded.
async fn welcome(
    ws: &mut Ws,
    hub: &Arc<Hub>,
    registry: &Peer,
    session: u64,
) -> Result<(), Refusal> {
    let (db, live) = (hub.db.clone(), hub.clone());
    let (id, incarnation, version) = (
        registry.id.clone(),
        registry.incarnation.clone(),
        registry.version,
    );
    let recorded = tokio::task::spawn_blocking(move || {
        db.record_registry_session(
            &id,
            Some(session),
            &incarnation,
            version,
            crate::now_secs(),
            || live.is_current(&id, session),
        )
    })
    .await?;
    match recorded {
        Ok(true) => {}
        Ok(false) => {
            return Err(Refusal::new(
                RefusalCode::Superseded,
                "superseded by a newer session of this registry",
            ));
        }
        Err(e) if e.is::<NotEnrolled>() => return Err(Refusal::new(RefusalCode::Revoked, REMOVED)),
        Err(e) => return Err(e.into()),
    }
    let text = serde_json::to_string(&HubMsg::Welcome {
        heartbeat_secs: hub.heartbeat_secs(),
    })
    .map_err(anyhow::Error::from)?;
    send_text(ws, text).await.map_err(Refusal::gone)
}

/// Store what the registry reports, send it what the hub wants of it, ping it every
/// heartbeat, and end when it goes quiet. `Ok` carries why the session ended normally.
async fn serve(
    ws: &mut Ws,
    hub: &Arc<Hub>,
    registry: &Peer,
    session: u64,
    ending: &Ending,
) -> Result<&'static str> {
    let quiet = hub.heartbeat * MISSED_HEARTBEATS;
    let mut ping = tokio::time::interval(hub.heartbeat);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut deadline = tokio::time::Instant::now() + quiet;
    let mut steer = Steer {
        session,
        ..Steer::default()
    };
    // Store filesystem size from this session's latest inventory, or 0 before the first.
    let mut store_size = 0;
    // When this session's last heartbeat was received.
    let mut gauged = None;
    loop {
        tokio::select! {
            () = ending.notify.notified() => {
                let (code, reason, why) = if ending.revoked.load(Ordering::Relaxed) {
                    (RefusalCode::Revoked, REMOVED, "removed")
                } else {
                    (
                        RefusalCode::Superseded,
                        "superseded by a newer session of this registry",
                        "superseded by a newer session",
                    )
                };
                refuse(ws, code, reason).await;
                return Ok(why);
            }
            () = ending.kick.notified() => steer.sync(ws, hub, registry).await?,
            _ = ping.tick() => {
                tokio::time::timeout(hub.heartbeat, ws.send(Message::Ping(Default::default())))
                    .await
                    .map_err(|_| anyhow!("the registry is not reading"))?
                    .map_err(|e| anyhow!("pinging: {e}"))?;
            }
            () = tokio::time::sleep_until(deadline) => {
                bail!("nothing heard for {}s", quiet.as_secs());
            }
            frame = ws.next() => {
                let text = match frame {
                    None => return Ok("connection closed"),
                    Some(Err(e)) => bail!("reading: {e}"),
                    Some(Ok(Message::Close(_))) => return Ok("closed by the registry"),
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        deadline = tokio::time::Instant::now() + quiet;
                        hub.heard(&registry.id, session);
                        continue;
                    }
                    Some(Ok(_)) => bail!("the registry sent a frame that is not text"),
                };
                deadline = tokio::time::Instant::now() + quiet;
                hub.heard(&registry.id, session);
                let msg: RegistryMsg = serde_json::from_str(text.as_str())
                    .context("the registry sent a message this hub does not understand")?;
                let mut report = None;
                let mut inventory = false;
                let write = match msg {
                    RegistryMsg::Inventory(mut i) => {
                        i.make_display_safe();
                        if let Some(host) = &i.host {
                            hub.host_inventory(&Source::registry(&registry.id), session, host);
                        }
                        store_size = i.store_size_bytes;
                        inventory = true;
                        RegistryWrite::Inventory(i)
                    }
                    RegistryMsg::Heartbeat(mut h) => {
                        let source = Source::registry(&registry.id);
                        // Strip cumulative counters from the stored heartbeat. Usage history
                        // records derived samples.
                        if let Some(usage) = h.usage.take() {
                            let gauges = Gauges {
                                mem_available_mib: h.mem_available_mib,
                                admission: None,
                            };
                            hub.record_host_usage(&source, session, usage, gauges);
                        }
                        // Store gauges cover consecutive receipts within the session timeout,
                        // even when host counters are absent.
                        let now = tokio::time::Instant::now();
                        let since = gauged.replace(now).map(|t| now.duration_since(t));
                        if let Some(span) = since.filter(|s| *s <= quiet) {
                            let storage = Storage {
                                free_bytes: h.store_free(),
                                size_bytes: store_size,
                                connections: h.connections,
                                max_connections: h.max_connections,
                                uploads: h.uploads,
                                locks: h.locks,
                            };
                            hub.record_storage(&source, session, storage, span);
                        }
                        RegistryWrite::Heartbeat(h)
                    }
                    RegistryMsg::Usage(mut u) => {
                        u.make_display_safe();
                        RegistryWrite::Usage(u)
                    }
                    RegistryMsg::Report(mut r) => {
                        r.make_display_safe();
                        let first = steer.applied.replace(r.applied).is_none();
                        report = Some(first.then(|| r.clone()));
                        RegistryWrite::Report(r)
                    }
                    RegistryMsg::Ack(ack) => {
                        acknowledge(ws, hub, registry, session, ack).await?;
                        continue;
                    }
                };
                if let Some(why) = store(ws, hub, registry, session, write).await? {
                    return Ok(why);
                }
                if inventory {
                    // A key that cannot be read or written must not cost the registry its
                    // session: it is still steered, and takes tokens once the hub can sync.
                    if let Err(e) = sync_tokens(hub, registry).await {
                        eprintln!(
                            "vk-hub: registry {}: syncing its token keys: {e:#}",
                            registry.id
                        );
                    }
                    // Whether it takes nodes' tokens may have changed.
                    hub.token_keys.node_access_changed();
                    steer.sync(ws, hub, registry).await?;
                }
                if let Some(first) = report {
                    if let Some(r) = first {
                        settle_unreported_updates(hub, registry, session, r).await?;
                    }
                    steer.sync(ws, hub, registry).await?;
                }
            }
        }
    }
}

/// Track applied and sent state. Send each missing desired generation and pending command
/// once per session, after the first report.
#[derive(Default)]
struct Steer {
    /// The hub's number for this session.
    session: u64,
    applied: Option<Option<u64>>,
    sent_generation: Option<u64>,
    sent_commands: HashSet<String>,
}

impl Steer {
    async fn sync(&mut self, ws: &mut Ws, hub: &Hub, registry: &Peer) -> Result<()> {
        let Some(applied) = self.applied else {
            return Ok(());
        };
        let db = hub.db.clone();
        let id = registry.id.clone();
        let (row, pending) = tokio::task::spawn_blocking(move || {
            anyhow::Ok((
                db.registry(&id)?,
                db.pending_registry_commands(&id, crate::now_secs())?,
            ))
        })
        .await??;
        // Older registries disconnect on unknown commands. Withhold deletes from them.
        // Unacknowledged deletes can expire while the registry runs an older release.
        let deletes = row
            .as_ref()
            .and_then(|r| r.inventory.as_ref())
            .is_some_and(|i| i.deletes);
        if let Some(desired) = row.and_then(|r| r.desired)
            && applied < Some(desired.generation)
            && self.sent_generation != Some(desired.generation)
        {
            self.sent_generation = Some(desired.generation);
            send(ws, &HubRegistryMsg::Desired(desired)).await?;
        }
        let ids: Vec<String> = pending
            .into_iter()
            .filter(|c| {
                (c.op.delete_kind().is_none() || deletes) && !self.sent_commands.contains(&c.id)
            })
            .map(|c| c.id)
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        // Taken as they stand when marked sent, in one write: an abort that expires one first
        // has it sent expired, and one after knows it was sent.
        let (db, id) = (hub.db.clone(), registry.id.clone());
        let session = Some(self.session);
        let (taken, refused) = tokio::task::spawn_blocking(move || {
            db.take_registry_session_commands(&id, session, &ids, crate::now_secs())
        })
        .await??;
        if refused {
            hub.changed(&registry.id);
            // `/updates` shows update outcomes.
            hub.touch();
        }
        for command in taken {
            self.sent_commands.insert(command.id.clone());
            send(ws, &HubRegistryMsg::Command(command)).await?;
        }
        Ok(())
    }
}

/// Bring the registry's token state up to date after its inventory: one that announces it
/// takes tokens gets its default namespaces and the signing keys.
async fn sync_tokens(hub: &Arc<Hub>, registry: &Peer) -> Result<()> {
    let hub = hub.clone();
    let id = registry.id.clone();
    tokio::task::spawn_blocking(move || crate::tokens::sync_registry(&hub, &id)).await?
}

/// Settle accepted updates missing from session `session`'s first `report` only while
/// that session is current.
async fn settle_unreported_updates(
    hub: &Arc<Hub>,
    registry: &Peer,
    session: u64,
    report: Report,
) -> Result<()> {
    let (db, live) = (hub.db.clone(), hub.clone());
    let id = registry.id.clone();
    let settled = tokio::task::spawn_blocking(move || {
        db.settle_unreported_updates(&id, &report, crate::now_secs(), || {
            live.is_current(&id, session)
        })
    })
    .await??;
    if settled {
        hub.changed(&registry.id);
        hub.touch();
    }
    Ok(())
}

/// Acknowledge a stored outcome, sent in `session`, with [`HubRegistryMsg::Recorded`]. For an
/// unknown command, version 2 sends [`HubRegistryMsg::Forgotten`]. Version 1 always sends
/// `Recorded`. One from a superseded session is neither stored nor answered.
async fn acknowledge(
    ws: &mut Ws,
    hub: &Hub,
    registry: &Peer,
    session: u64,
    ack: vk_hub_proto::CommandAck,
) -> Result<()> {
    let db = hub.db.clone();
    let id = registry.id.clone();
    let answer = ack.clone();
    let stored = tokio::task::spawn_blocking(move || {
        db.record_registry_session_ack(&id, Some(session), &ack, crate::now_secs())
    })
    .await??;
    if stored == AckStored::Now {
        hub.changed(&registry.id);
        // A command's outcome: `/updates` shows an update's; any other's renders it alike.
        hub.touch();
    }
    let reply = match stored {
        AckStored::Superseded => return Ok(()),
        AckStored::Unknown if registry.version >= vk_hub_proto::registry::DELETES => {
            HubRegistryMsg::Forgotten(answer)
        }
        _ => HubRegistryMsg::Recorded(answer),
    };
    send(ws, &reply).await
}

/// Store `write`, sent in `session`; `Some` carries why the session ends, the registry having
/// been removed.
async fn store(
    ws: &mut Ws,
    hub: &Hub,
    registry: &Peer,
    session: u64,
    write: RegistryWrite,
) -> Result<Option<&'static str>> {
    let db = hub.db.clone();
    let id = registry.id.clone();
    let now = crate::now_secs();
    // `/updates` shows a registry's version and update from these, not its heartbeats.
    let updates_shown = matches!(
        write,
        RegistryWrite::Inventory(_) | RegistryWrite::Report(_)
    );
    let written = tokio::task::spawn_blocking(move || {
        db.record_registry_from_session(&id, write, now, Some(session))
    })
    .await?;
    match written {
        // Superseded by a newer session: nothing was stored.
        Ok(false) => Ok(None),
        Ok(true) => {
            hub.changed(&registry.id);
            if updates_shown {
                hub.touch();
            }
            Ok(None)
        }
        Err(e) if e.is::<NotEnrolled>() => {
            refuse(ws, RefusalCode::Revoked, REMOVED).await;
            Ok(Some("removed"))
        }
        Err(e) => Err(e),
    }
}

/// End the session with [`HubRegistryMsg::Refused`], then close.
async fn refuse(ws: &mut Ws, code: RefusalCode, reason: &str) {
    let msg = HubRegistryMsg::Refused {
        code,
        reason: reason.to_string(),
    };
    let _ = tokio::time::timeout(HANDSHAKE_STEP, async {
        let _ = send(ws, &msg).await;
        let _ = ws.close(None).await;
    })
    .await;
}

async fn send(ws: &mut Ws, msg: &HubRegistryMsg) -> Result<()> {
    send_text(
        ws,
        serde_json::to_string(msg).context("encoding a message")?,
    )
    .await
}

async fn send_text(ws: &mut Ws, text: String) -> Result<()> {
    tokio::time::timeout(HEARTBEAT, ws.send(Message::text(text)))
        .await
        .map_err(|_| anyhow!("the registry is not reading"))?
        .map_err(|e| anyhow!("sending: {e}"))
}

/// A registry as `vk-hub registries` lists it and its page shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryView {
    pub id: String,
    pub connected: bool,
    #[serde(flatten)]
    pub row: RegistryRow,
    /// Its latest store count, which the row's usage gives.
    #[serde(skip)]
    pub latest: Option<crate::store::StoreCount>,
}

/// Every registry, with whether it has a session now.
pub fn views(hub: &Hub) -> Result<Vec<RegistryView>> {
    let mut views: Vec<RegistryView> = (hub.db.registries()?.into_iter())
        .map(|(id, row)| view(hub, id, row))
        .collect::<Result<_>>()?;
    views.sort_by(|a, b| a.row.hostname.cmp(&b.row.hostname).then(a.id.cmp(&b.id)));
    Ok(views)
}

/// Registry `id`, and the commands kept for it; `None` when there is none.
pub fn detail(hub: &Hub, id: &str) -> Result<Option<(RegistryView, Vec<RegistryCommandRow>)>> {
    let Some(row) = hub.db.registry(id)? else {
        return Ok(None);
    };
    let commands = hub.db.registry_commands(id)?;
    Ok(Some((view(hub, id.to_string(), row)?, commands)))
}

/// Registry `id`'s `row`, with its latest store count as the usage history ranks it now.
fn view(hub: &Hub, id: String, row: RegistryRow) -> Result<RegistryView> {
    let (row, latest) = hub.db.registry_as_of(&id, row, crate::now_secs())?;
    Ok(RegistryView {
        connected: hub.reach(&id) == Reach::Connected,
        id,
        row,
        latest,
    })
}

/// Thin counts and expire counts and GC runs hourly, even for silent registries.
pub async fn prune_history(hub: Arc<Hub>) {
    let mut every = tokio::time::interval(PRUNE_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let db = hub.db.clone();
        match tokio::task::spawn_blocking(move || db.prune_registry_history(crate::now_secs()))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("vk-hub: pruning the registries' history: {e:#}"),
            Err(e) => eprintln!("vk-hub: pruning the registries' history: {e}"),
        }
    }
}

const PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// Change registry `id`'s desired state as `actor`, and have its session send it; `None` when
/// it was already so.
pub fn set(
    hub: &Hub,
    actor: &str,
    id: &str,
    change: RegistryChange,
) -> Result<Option<DesiredState>> {
    let desired = hub
        .db
        .set_registry_desired(id, change, actor, crate::now_secs())?;
    if desired.is_some() {
        hub.kick(id);
        hub.changed(id);
    }
    Ok(desired)
}

/// Have registry `id` make itself read-only, writable, or as its config has it (`None`).
pub fn read_only(
    hub: &Hub,
    actor: &str,
    id: &str,
    read_only: Option<bool>,
) -> Result<Option<DesiredState>> {
    set(
        hub,
        actor,
        id,
        RegistryChange {
            read_only: Some(read_only),
            ..RegistryChange::default()
        },
    )
}

/// Bind or unbind a flat store on registry `id`.
pub fn flat(hub: &Hub, actor: &str, id: &str, edit: FlatEdit) -> Result<Option<DesiredState>> {
    set(
        hub,
        actor,
        id,
        RegistryChange {
            flat: Some(edit),
            ..RegistryChange::default()
        },
    )
}

/// Have registry `id` run gc on `schedule`, or not at all (`None`).
pub fn gc_schedule(
    hub: &Hub,
    actor: &str,
    id: &str,
    schedule: Option<GcPolicy>,
) -> Result<Option<DesiredState>> {
    if let Some(gc) = schedule {
        check_gc(gc.retention_days, gc.grace_days)?;
        if gc.every_secs < 600 {
            bail!("a gc runs at most every 10 minutes");
        }
    }
    set(
        hub,
        actor,
        id,
        RegistryChange {
            gc: Some(schedule),
            ..RegistryChange::default()
        },
    )
}

fn check_gc(retention_days: u64, grace_days: u64) -> Result<()> {
    if retention_days == 0 {
        bail!("a retention must be at least 1 day");
    }
    if grace_days == 0 {
        bail!("a grace of 0 days would sweep pushes in flight");
    }
    Ok(())
}

/// Have registry `id` run gc now.
pub fn gc(
    hub: &Hub,
    actor: &str,
    id: &str,
    retention_days: u64,
    grace_days: u64,
    dry_run: bool,
) -> Result<Command> {
    check_gc(retention_days, grace_days)?;
    issue(
        hub,
        actor,
        id,
        Operation::Gc {
            retention_days,
            grace_days,
            dry_run,
        },
    )
}

/// What a delete command removes from a registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Deletion {
    /// A repository's tags; gc then frees the blobs no other repository uses.
    Repository { name: String },
    /// Several repositories' tags, in one command: as many as
    /// [`delete_batch_fits`](vk_hub_proto::registry::delete_batch_fits) takes, each named once.
    Repositories { names: Vec<String> },
    /// Every object of the flat store bound at `files/<prefix>`.
    Flat { prefix: String },
}

impl Deletion {
    fn operation(self) -> Operation {
        match self {
            Deletion::Repository { name } => Operation::DeleteRepository { name },
            Deletion::Repositories { names } => Operation::DeleteRepositories { names },
            Deletion::Flat { prefix } => Operation::DeleteFlat { prefix },
        }
    }
}

/// Issue a delete if the registry's last inventory advertises support and permission.
pub fn delete(hub: &Hub, actor: &str, id: &str, what: Deletion) -> Result<Command> {
    let row = hub
        .db
        .registry(id)?
        .ok_or_else(|| NotEnrolled(id.to_string()))?;
    if let Some(why) = delete_refusal(&row) {
        bail!("{why}");
    }
    match &what {
        Deletion::Repository { name } if !vk_hub_proto::registry::valid_repository(name) => {
            bail!("{name:?} is not a repository name")
        }
        Deletion::Repositories { names } => {
            use vk_hub_proto::registry::{MAX_DELETE_BYTES, MAX_DELETE_NAMES, delete_batch_fits};
            if !delete_batch_fits(names) {
                bail!(
                    "name 1 to {MAX_DELETE_NAMES} repositories, of at most {MAX_DELETE_BYTES} \
                     bytes together"
                )
            }
            let mut seen = std::collections::BTreeSet::new();
            for name in names {
                if !vk_hub_proto::registry::valid_repository(name) {
                    bail!("{name:?} is not a repository name")
                }
                if !seen.insert(name) {
                    bail!("{name} is named twice")
                }
            }
        }
        Deletion::Flat { prefix } if !vk_hub_proto::registry::valid_flat_prefix(prefix) => {
            bail!("{prefix:?} is not a flat store prefix")
        }
        _ => {}
    }
    issue(hub, actor, id, what.operation())
}

/// Why registry `row` would refuse a delete command, going by what it last reported.
pub fn delete_refusal(row: &RegistryRow) -> Option<String> {
    let Some(inventory) = &row.inventory else {
        return Some(format!("registry {} has not reported in yet", row.hostname));
    };
    if !inventory.deletes {
        return Some(format!(
            "registry {} runs a version that cannot delete; update it first",
            row.hostname
        ));
    }
    if !row.takes_deletes() {
        return Some(format!(
            "registry {} does not let the hub delete: its [hub] allow lacks {}",
            row.hostname,
            vk_hub_proto::registry::ALLOW_DELETE
        ));
    }
    None
}

/// Whether registry `row` lets the hub update it, as it last reported: `None` until it reports
/// its inventory.
pub fn takes_updates(row: &RegistryRow) -> Option<bool> {
    let inventory = row.inventory.as_ref()?;
    Some(
        inventory
            .allow
            .iter()
            .any(|a| a == vk_hub_proto::registry::ALLOW_UPDATE),
    )
}

/// Why registry `row` would refuse to update to `release`, going by what it last reported: its
/// `[hub] allow` lacks `update`, or it takes only signed releases and this one is not. The
/// registry checks again, with what the hub cannot see: its keys, its version and its binary.
pub fn update_refusal(row: &RegistryRow, release: &Release) -> Option<String> {
    let allow = vk_hub_proto::registry::ALLOW_UPDATE;
    if takes_updates(row) == Some(false) {
        return Some(format!(
            "registry {} does not let the hub update it: its [hub] allow lacks {allow}",
            row.hostname
        ));
    }
    if row.inventory.as_ref().is_some_and(|i| i.requires_signed) && release.row.signature.is_none()
    {
        return Some(format!(
            "registry {} takes only signed releases, and {} {} is unsigned: add it with the \
             signature `vk release-key sign --program {}` makes",
            row.hostname,
            release.row.program(),
            release.row.version,
            Program::Registry
        ));
    }
    None
}

/// Refuse to update registry `row` to `release` when it is not a `vk-registry` release, or
/// when [`update_refusal`] says the registry would refuse it.
pub fn check_update(row: &RegistryRow, release: &Release) -> Result<()> {
    let registry = Program::Registry;
    if !release.row.is(registry) {
        bail!(
            "release {} is {} {}, not a {registry} release: add one with `vk-hub release add \
             --program {registry}`",
            crate::store::short(&release.sha256),
            release.row.program(),
            release.row.version
        );
    }
    if let Some(why) = update_refusal(row, release) {
        bail!("{why}");
    }
    Ok(())
}

/// Update registry `id` to the `vk-registry` release whose sha256 starts with `release`.
pub fn update(hub: &Hub, actor: &str, id: &str, release: &str) -> Result<Command> {
    // Held from the lookup to the command, so the release cannot be removed between them.
    let _held = hub.releases_lock();
    let release = hub.db.resolve_release(release)?;
    issue_update(hub, actor, id, &release, None)
}

/// [`update`] registry `id` to `shown`, the release an operator confirmed for a registry running
/// `running` (`None`: not reported): refused unless the hub still holds the release as shown —
/// the same version and signature, not removed and added again otherwise — and the registry
/// still reports that version.
pub fn update_as_shown(
    hub: &Hub,
    actor: &str,
    id: &str,
    shown: &Release,
    running: Option<&str>,
) -> Result<Command> {
    let _held = hub.releases_lock();
    let held = hub.db.release(&shown.sha256)?;
    if held.as_ref() != Some(&shown.row) {
        bail!(
            "release {} changed since it was shown; look again",
            crate::store::short(&shown.sha256)
        );
    }
    issue_update(hub, actor, id, shown, Some(running))
}

/// Send registry `id` the update to `release`, the releases lock held; with `running`, only
/// while the registry reports that version.
fn issue_update(
    hub: &Hub,
    actor: &str,
    id: &str,
    release: &Release,
    running: Option<Option<&str>>,
) -> Result<Command> {
    let row = hub
        .db
        .registry(id)?
        .ok_or_else(|| NotEnrolled(id.to_string()))?;
    if let Some(running) = running
        && row.inventory.as_ref().map(|i| i.version.as_str()) != running
    {
        bail!(
            "registry {} changed version since it was shown; look again",
            row.hostname
        );
    }
    check_update(&row, release)?;
    issue(hub, actor, id, update_operation(release))
}

/// The command updating a registry to `release`.
pub fn update_operation(release: &Release) -> Operation {
    Operation::Update {
        version: release.row.version.clone(),
        sha256: release.sha256.clone(),
        size: release.row.size,
        signature: release.row.signature.clone(),
    }
}

fn issue(hub: &Hub, actor: &str, id: &str, op: Operation) -> Result<Command> {
    let command = hub
        .db
        .issue_registry_command(id, op, COMMAND_TTL, actor, crate::now_secs())?;
    eprintln!(
        "vk-hub: registry {id}: {actor} issued {} (command {})",
        crate::store::registry_operation_name(&command.op),
        command.id
    );
    hub.kick(id);
    hub.changed(id);
    if matches!(command.op, Operation::Update { .. }) {
        hub.touch();
    }
    Ok(command)
}

/// The most a registry's CA may hold: a few certificates, well within what the admin socket
/// carries in one request and what a node takes.
pub const MAX_CA_PEM: usize = 32 * 1024;

/// Bind registry `id` to `url` and the CA `ca_pem` its certificate chains to there, or unbind
/// it, as `actor`; whether it changed. The CA must hold certificates, as a node checks it.
pub fn set_url(
    hub: &Hub,
    actor: &str,
    id: &str,
    url: Option<&str>,
    ca_pem: Option<&str>,
) -> Result<bool> {
    if let Some(pem) = ca_pem {
        if pem.len() > MAX_CA_PEM {
            bail!("the CA is over {MAX_CA_PEM} bytes");
        }
        vk_peer::net::roots_from_pem(pem.as_bytes(), std::path::Path::new("the CA"))?;
    }
    let changed = hub
        .db
        .set_registry_url(id, url, ca_pem, actor, crate::now_secs())?;
    if changed {
        hub.changed(id);
        crate::settings::steer(hub);
    }
    Ok(changed)
}

/// Store namespace `ns` on registry `id` as `actor`, and send the retention it sets.
#[cfg(test)]
pub fn put_namespace(
    hub: &Hub,
    actor: &str,
    id: &str,
    ns: &crate::store::NamespaceRow,
) -> Result<()> {
    put_namespace_with(hub, actor, id, ns.clone(), false, Expect::Any).map(drop)
}

/// Like [`put_namespace`], with the write precondition `expect`. When `keep_isolate` is set,
/// preserve the stored isolated refs. Return the stored namespace
/// ([`crate::store::Db::put_namespace_with`]).
pub fn put_namespace_with(
    hub: &Hub,
    actor: &str,
    id: &str,
    ns: crate::store::NamespaceRow,
    keep_isolate: bool,
    expect: Expect<'_>,
) -> Result<crate::store::NamespaceRow> {
    let ns = hub
        .db
        .put_namespace_with(id, ns, keep_isolate, expect, actor, crate::now_secs())?;
    sync_after_namespaces(hub, id);
    hub.changed(id);
    crate::settings::steer(hub);
    Ok(ns)
}

/// Remove namespace `name` from registry `id` as `actor`. Return false if absent.
/// A supplied revision must match the stored row.
pub fn remove_namespace(
    hub: &Hub,
    actor: &str,
    id: &str,
    name: &str,
    revision: Option<&str>,
) -> Result<bool> {
    let removed = hub
        .db
        .remove_namespace(id, name, revision, actor, crate::now_secs())?;
    if removed {
        sync_after_namespaces(hub, id);
        hub.changed(id);
        crate::settings::steer(hub);
    }
    Ok(removed)
}

/// Send registry `id` the retention its namespaces now set. The namespaces are stored
/// whatever happens here; a failure is logged, and the next sync sends them.
fn sync_after_namespaces(hub: &Hub, id: &str) {
    if let Err(e) = crate::tokens::sync_registry(hub, id) {
        eprintln!("vk-hub: registry {id}: syncing after a namespace change: {e:#}");
    }
}

/// Remove registry `id` as `actor` and end its session; whether there was one.
pub fn remove(hub: &Hub, actor: &str, id: &str) -> Result<bool> {
    let removed = hub.db.remove_registry(id, actor, crate::now_secs())?;
    if removed {
        hub.revoke_registry(id);
        hub.touch();
        crate::settings::steer(hub);
    }
    Ok(removed)
}

/// The columns of `vk-hub registries`, and of the web UI's registries table.
pub const COLUMNS: [&str; 9] = [
    "ID",
    "NAME",
    "REACH",
    "VERSION",
    "MODE",
    "STORE FREE",
    "WRITES",
    "GC",
    "LAST SEEN",
];

/// A registry's row in [`COLUMNS`] at `now`. Its strings are the registry's own, made safe
/// to print when they were stored.
pub fn cells(r: &RegistryView, now: u64) -> [String; 9] {
    let inventory = r.row.inventory.as_ref();
    let report = r.row.report.as_ref();
    let free = free(r);
    [
        r.id.clone(),
        r.row.hostname.clone(),
        if r.connected {
            "connected"
        } else {
            "unreachable"
        }
        .to_string(),
        inventory.map_or("-".to_string(), |i| i.version.clone()),
        inventory.map_or("-".to_string(), |i| i.mode.clone()),
        free,
        match report {
            Some(rep) if rep.read_only => "read-only".to_string(),
            Some(_) => "open".to_string(),
            None => "-".to_string(),
        },
        report.and_then(|rep| rep.gc).map_or("-".to_string(), |gc| {
            format!(
                "every {}",
                crate::human_duration(Duration::from_secs(gc.every_secs))
            )
        }),
        r.row.last_seen.map_or("never".to_string(), |at| {
            format!(
                "{} ago",
                crate::human_duration(crate::ago(now, at)).trim_end()
            )
        }),
    ]
}

/// `STORE FREE` shows free space and, when available, total filesystem size. A reported
/// read failure displays as `unknown`.
pub fn free(r: &RegistryView) -> String {
    match (
        r.row.heartbeat.as_ref().map(|h| h.store_free()),
        r.row.inventory.as_ref(),
    ) {
        (Some(Some(free)), Some(i)) if i.store_size_bytes > 0 => {
            format!("{} of {}", gib(free), gib(i.store_size_bytes))
        }
        (Some(Some(free)), _) => gib(free),
        (Some(None), _) => "unknown".to_string(),
        _ => "-".to_string(),
    }
}

/// Lines to print under the table: what each registry is doing or did that a column cannot
/// say.
pub fn notes(r: &RegistryView) -> Vec<String> {
    let mut notes = Vec::new();
    let name = &r.row.hostname;
    if let Some(report) = &r.row.report {
        if let Some(u) = &report.update {
            let mut line = format!(
                "{name}: update to {} {}",
                u.version,
                crate::store::update_phase_name(u.phase)
            );
            if let Some(m) = &u.message {
                line.push_str(&format!(": {m}"));
            }
            notes.push(line);
        }
        if let Some(gc) = &report.last_gc {
            let by = gc
                .command
                .as_ref()
                .map_or(String::new(), |c| format!(" (command {c})"));
            notes.push(match &gc.error {
                Some(e) => format!("{name}: last gc{by} failed: {e}"),
                None => format!(
                    "{name}: last gc{by}{} dropped {} tags and {} blobs, {} freed",
                    if gc.dry_run { " (dry run)" } else { "" },
                    gc.tags_dropped,
                    gc.blobs_dropped,
                    gib(gc.bytes_freed)
                ),
            });
        }
        if !report.refused.is_empty() {
            notes.push(format!(
                "{name}: its config does not let the hub set {}",
                report.refused.join(", ")
            ));
        }
    }
    notes
}

/// `bytes` in GiB, one decimal.
pub fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / f64::from(1u32 << 30))
}
