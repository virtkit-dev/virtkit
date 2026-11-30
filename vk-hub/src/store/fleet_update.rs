//! Fleet updates ([`crate::fleet_update`]): their rows, the hold they keep on every other
//! update, and each step applied in one write with the commands it issues and its audit lines.

use anyhow::{Context, Result, bail};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use vk_hub_proto::gitlab::RunnerState;

use super::registries::{
    REGISTRIES, REGISTRY_COMMANDS, RegistryCommandRow, insert_registry_command,
};
use super::relay_commands::{Expired, RELAY_COMMANDS, RelayCommandRow, insert_relay_command};
use super::relays::{RELAYS, RelayRow};
use super::{
    COMMANDS, CommandRow, Db, NODES, NodeRow, Program, RELEASES, ROLLOUTS, RegistryRow, ReleaseRow,
    Sessions, append_audit, command_range, decode, encode, insert_rollout, node_current,
    of_live_session, release_in,
};
use crate::fleet_update::{
    Action, CommandFacts, Effect, Facts, HubFacts, MemberStatus, NodeFacts, PeerFacts, Phase,
    PlanRow, PlanState,
};
use crate::rollout::{RolloutAction, RolloutRow, RolloutState};

/// Key: the fleet update's ID. Value: JSON [`PlanRow`].
pub(super) const FLEET_UPDATES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("fleet_updates");

/// Who the audit log says steps fleet update `id`.
pub fn actor(id: &str) -> String {
    format!("fleet update {}", crate::rollout::short_id(id))
}

/// Read the format before decoding a [`PlanRow`]. Treat newer formats as paused and leave
/// control to a compatible hub. Read the rollout ID and each release pin independently so
/// an unfamiliar field cannot discard another pin.
pub(super) fn decode_plan(bytes: &[u8]) -> Result<PlanRow> {
    let head = decode::<serde_json::Map<String, serde_json::Value>>(bytes)?;
    let format = head
        .get("format")
        .and_then(serde_json::Value::as_u64)
        .map_or(0, |f| u32::try_from(f).unwrap_or(u32::MAX));
    if format <= crate::fleet_update::FORMAT {
        return decode(bytes);
    }
    let text = |key: &str| {
        head.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let pinned = head.get("releases");
    let release = |key: &str| {
        pinned
            .and_then(|r| r.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let created_at = head
        .get("created_at")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let hub = crate::fleet_update::Member {
        id: "hub".into(),
        hostname: "this hub".into(),
        from: None,
        status: MemberStatus::Pending,
        turn_at: None,
        unhealthy: Vec::new(),
        done_at: None,
        last_command: None,
    };
    Ok(PlanRow {
        format,
        version: text("version").unwrap_or_default(),
        created_at,
        created_by: text("created_by").unwrap_or_default(),
        releases: crate::fleet_update::Releases {
            hub: release("hub"),
            gitlab: release("gitlab"),
            registry: release("registry"),
            vk: release("vk"),
        },
        state: PlanState::Paused {
            reason: "started by a newer vk-hub, which alone drives and steers it".into(),
        },
        phase: Phase::Hub,
        phase_since: created_at,
        hub,
        relays: Vec::new(),
        registries: Vec::new(),
        nodes: Vec::new(),
        rollout: text("rollout"),
    })
}

/// Whether rollout `id` is the rollout of a fleet update of a later format, which only a newer
/// hub drives.
pub(super) fn foreign_rollout(txn: &redb::WriteTransaction, id: &str) -> Result<bool> {
    for entry in txn.open_table(FLEET_UPDATES)?.iter()? {
        let row = decode_plan(entry?.1.value())?;
        if row.format > crate::fleet_update::FORMAT && row.rollout.as_deref() == Some(id) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The fleet update in `txn` whose node rollout is `id`, still to take its outcome in: running
/// or paused, or aborted with a node it issued yet to end.
pub(super) fn rollout_owner(txn: &redb::WriteTransaction, id: &str) -> Result<Option<String>> {
    for entry in txn.open_table(FLEET_UPDATES)?.iter()? {
        let (plan, value) = entry?;
        let row = decode_plan(value.value())?;
        let open = match row.state {
            PlanState::Running | PlanState::Paused { .. } => true,
            PlanState::Aborted { .. } => row
                .nodes
                .iter()
                .any(|m| matches!(m.status, MemberStatus::Updating { .. })),
            PlanState::Done => false,
        };
        if open && row.rollout.as_deref() == Some(id) {
            return Ok(Some(plan.value().to_string()));
        }
    }
    Ok(None)
}

/// The fleet update holding every other update back in `txn`, if one does
/// ([`PlanRow::holds`]); one of a later format holds them too.
pub(super) fn holding(txn: &redb::WriteTransaction) -> Result<Option<(String, PlanRow)>> {
    find_holder(txn, |id, row| Some((id, row)))
}

/// The first `Some` that `found` returns for a fleet update in `txn` that may hold every other
/// update back; plans past it are not read. This hub keeps one such plan at a time, but after a
/// rollback it cannot tell which of a newer hub's plans still hold: each does.
pub(super) fn find_holder<T>(
    txn: &redb::WriteTransaction,
    mut found: impl FnMut(String, PlanRow) -> Option<T>,
) -> Result<Option<T>> {
    for entry in txn.open_table(FLEET_UPDATES)?.iter()? {
        let (id, value) = entry?;
        let row = decode_plan(value.value())?;
        if (row.holds() || row.format > crate::fleet_update::FORMAT)
            && let Some(t) = found(id.value().to_string(), row)
        {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// Refuse, inside `txn`, while a fleet update holds every other update back.
pub(super) fn refuse_held(txn: &redb::WriteTransaction) -> Result<()> {
    if let Some((id, row)) = holding(txn)? {
        bail!(
            "fleet update {} to {} is {}, and updates everything itself; abort it, or let it \
             finish, first",
            crate::rollout::short_id(&id),
            row.version,
            row.state.name()
        );
    }
    Ok(())
}

/// The commands of peer `id` a fleet update still waits on: kept, however long ago they
/// expired, so that the hold they keep ends only as the plan settles them and a late answer
/// still finds them.
pub(super) fn awaited(
    txn: &redb::WriteTransaction,
    id: &str,
) -> Result<std::collections::HashSet<String>> {
    let mut out = std::collections::HashSet::new();
    for entry in txn.open_table(FLEET_UPDATES)?.iter()? {
        let row = decode_plan(entry?.1.value())?;
        out.extend(
            row.members()
                .filter(|(_, m)| m.id == id)
                .filter_map(|(_, m)| crate::fleet_update::command_of(&m.status))
                .map(str::to_string),
        );
    }
    Ok(out)
}

/// Whether a fleet update that may hold pins release `sha256`, and so keeps it on the hub.
pub(super) fn keeps(txn: &redb::WriteTransaction, sha256: &str) -> Result<Option<String>> {
    find_holder(txn, |id, row| {
        let r = &row.releases;
        [&r.hub, &r.gitlab, &r.registry, &r.vk]
            .into_iter()
            .any(|s| s.as_deref() == Some(sha256))
            .then(|| {
                format!(
                    "fleet update {} to {} installs this release",
                    crate::rollout::short_id(&id),
                    row.version
                )
            })
    })
}

/// The updates of relays, registries and nodes still under way at `now` in `txn`, each said
/// as a reason a fleet update cannot start. An update accepted, or sent to a relay or a
/// registry, counts as for an update issued by hand, unless neither the peer nor its answer has
/// been heard of for [`crate::fleet_update::UPDATE_WAIT`]: one that never comes back leaves no
/// update to wait for.
pub(super) fn updates_under_way(txn: &redb::WriteTransaction, now: u64) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let relay_commands = txn.open_table(RELAY_COMMANDS)?;
    for entry in txn.open_table(RELAYS)?.iter()? {
        let (id, value) = entry?;
        let row = decode::<RelayRow>(value.value())?;
        let (start, end) = command_range(id.value());
        for command in relay_commands.range(start.as_str()..end.as_str())? {
            let c = decode::<RelayCommandRow>(command?.1.value())?;
            if c.updating(&row, now)
                && !((c.outcome.is_some() || c.delivered)
                    && crate::fleet_update::silent(row.heard_at, c.outcome_at, now))
            {
                out.push(format!(
                    "relay {} has an update under way",
                    vk_hub_proto::display_safe(&row.hostname)
                ));
                break;
            }
        }
    }
    let registry_commands = txn.open_table(REGISTRY_COMMANDS)?;
    for entry in txn.open_table(REGISTRIES)?.iter()? {
        let (id, value) = entry?;
        let row = decode::<RegistryRow>(value.value())?;
        let (start, end) = command_range(id.value());
        for command in registry_commands.range(start.as_str()..end.as_str())? {
            let c = decode::<RegistryCommandRow>(command?.1.value())?;
            if c.updating(&row, now)
                && !((c.outcome.is_some() || c.delivered)
                    && crate::fleet_update::silent(row.heard_at, c.outcome_at, now))
            {
                out.push(format!(
                    "registry {} has an update under way",
                    vk_hub_proto::display_safe(&row.hostname)
                ));
                break;
            }
        }
    }
    let commands = txn.open_table(COMMANDS)?;
    for entry in txn.open_table(NODES)?.iter()? {
        let (id, value) = entry?;
        let row = decode::<NodeRow>(value.value())?;
        let (start, end) = command_range(id.value());
        for command in commands.range(start.as_str()..end.as_str())? {
            let c = decode::<CommandRow>(command?.1.value())?;
            if matches!(c.command.op, vk_hub_proto::Operation::Update { .. })
                && c.live(now)
                && !(c.outcome.is_some()
                    && crate::fleet_update::silent(row.heard_at, c.outcome_at, now))
            {
                out.push(format!(
                    "node {} ({}) has an update under way",
                    vk_hub_proto::display_safe(&row.hostname),
                    crate::rollout::short_id(id.value())
                ));
                break;
            }
        }
    }
    Ok(out)
}

/// Whether the relays, registries and nodes enrolled in `txn`, with the versions they report,
/// are other than `row`'s members as frozen.
fn members_changed(txn: &redb::WriteTransaction, row: &PlanRow) -> Result<bool> {
    type Frozen = Vec<(String, Option<String>)>;
    let frozen = |members: &[crate::fleet_update::Member]| -> Frozen {
        let mut out: Frozen = members
            .iter()
            .map(|m| (m.id.clone(), m.from.clone()))
            .collect();
        out.sort();
        out
    };
    let mut relays = Frozen::new();
    for entry in txn.open_table(RELAYS)?.iter()? {
        let (id, value) = entry?;
        let r = decode::<RelayRow>(value.value())?;
        relays.push((id.value().to_string(), r.inventory.map(|i| i.version)));
    }
    let mut registries = Frozen::new();
    for entry in txn.open_table(REGISTRIES)?.iter()? {
        let (id, value) = entry?;
        let r = decode::<RegistryRow>(value.value())?;
        registries.push((id.value().to_string(), r.inventory.map(|i| i.version)));
    }
    let mut nodes = Frozen::new();
    for entry in txn.open_table(NODES)?.iter()? {
        let (id, value) = entry?;
        let n = decode::<NodeRow>(value.value())?;
        nodes.push((id.value().to_string(), n.inventory.map(|i| i.versions.vk)));
    }
    Ok(relays != frozen(&row.relays)
        || registries != frozen(&row.registries)
        || nodes != frozen(&row.nodes))
}

/// Whether the releases held in `txn` no longer make `row` what a preview shows: a newer
/// version is held, or a program it installs no longer has the build it pins as its only one
/// at its version.
fn releases_changed(txn: &redb::WriteTransaction, row: &PlanRow) -> Result<bool> {
    let mut held = Vec::new();
    for entry in txn.open_table(RELEASES)?.iter()? {
        let (sha, value) = entry?;
        held.push((
            sha.value().to_string(),
            decode::<ReleaseRow>(value.value())?,
        ));
    }
    let newer = held.iter().any(|(_, r)| {
        crate::target::order(&r.version, &row.version) == Some(std::cmp::Ordering::Greater)
    });
    let r = &row.releases;
    let builds = [
        (Program::Hub, &r.hub),
        (Program::Gitlab, &r.gitlab),
        (Program::Registry, &r.registry),
        (Program::Vk, &r.vk),
    ]
    .into_iter()
    .filter_map(|(program, sha)| Some((program, sha.as_deref()?)))
    .any(|(program, pinned)| {
        let mut builds = held
            .iter()
            .filter(|(_, h)| h.is(program) && h.version == row.version);
        !matches!((builds.next(), builds.next()), (Some((sha, _)), None) if sha == pinned)
    });
    Ok(newer || builds)
}

/// What [`Db::advance_fleet_update`] leaves to the hub once committed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Advanced {
    pub changed: bool,
    /// Ask the hub to update itself to this release (sha256) under this ID.
    pub start_hub: Option<(String, String)>,
    /// The peers given a command, whose sessions send it.
    pub issued: Vec<String>,
}

impl Db {
    /// Every fleet update: the one holding every other update back first, then newest first,
    /// those started in the same second by ID.
    pub fn fleet_updates(&self) -> Result<Vec<(String, PlanRow)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(FLEET_UPDATES)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            out.push((key.value().to_string(), decode_plan(value.value())?));
        }
        let holds = |r: &PlanRow| r.holds() || r.format > crate::fleet_update::FORMAT;
        out.sort_by(|a, b| {
            (holds(&b.1), b.1.created_at, &a.0).cmp(&(holds(&a.1), a.1.created_at, &b.0))
        });
        Ok(out)
    }

    /// The fleet update holding every other update back, if one does.
    pub fn fleet_update_holding(&self) -> Result<Option<(String, PlanRow)>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let held = holding(&txn)?;
        txn.abort().context("ending a read")?;
        Ok(held)
    }

    /// The updates of relays, registries and nodes still under way at `now`, each said as a
    /// reason a fleet update cannot start.
    pub fn updates_under_way(&self, now: u64) -> Result<Vec<String>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let out = updates_under_way(&txn, now)?;
        txn.abort().context("ending a read")?;
        Ok(out)
    }

    /// Record fleet update `id` and audit it as `actor` in one write transaction. Run `check`
    /// and verify that enrollment, member versions, the newest version and its selected builds
    /// still match the preview. A missing release, another update hold, a running or paused
    /// rollout, or an outstanding relay, registry or node update blocks the write.
    pub fn create_fleet_update(
        &self,
        id: &str,
        row: &PlanRow,
        actor: &str,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        refuse_held(&txn)?;
        super::refuse_active_rollout(&txn)?;
        if let Some(why) = updates_under_way(&txn, row.created_at)?.into_iter().next() {
            bail!("{why}");
        }
        if members_changed(&txn, row)? {
            bail!("what the update would do changed since it was shown; look again");
        }
        let r = &row.releases;
        for sha in [&r.hub, &r.gitlab, &r.registry, &r.vk]
            .into_iter()
            .flatten()
        {
            if release_in(&txn, sha)?.is_none() {
                bail!("there is no release {sha}");
            }
        }
        if releases_changed(&txn, row)? {
            bail!("what the update would do changed since it was shown; look again");
        }
        check()?;
        txn.open_table(FLEET_UPDATES)?
            .insert(id, encode(row)?.as_slice())?;
        let count = |phase| row.phase_members(phase).len();
        let event = format!(
            "{actor} started fleet update {} to {}: the hub, {} GitLab relay(s), {} \
             registry(ies), {} node(s)",
            crate::rollout::short_id(id),
            row.version,
            count(Phase::Relays),
            count(Phase::Registries),
            count(Phase::Nodes)
        );
        append_audit(&txn, None, actor, &event, row.created_at)?;
        txn.commit().context("recording a fleet update")
    }

    /// Pause, resume or abort fleet update `id`, audited as `actor`'s, its rollout with it.
    pub fn steer_fleet_update(
        &self,
        id: &str,
        action: Action,
        actor: &str,
        now: u64,
    ) -> Result<PlanRow> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some(mut row) = txn
            .open_table(FLEET_UPDATES)?
            .get(id)?
            .map(|g| decode_plan(g.value()))
            .transpose()?
        else {
            bail!("there is no fleet update {id}");
        };
        if row.format > crate::fleet_update::FORMAT {
            bail!("fleet update {id} was started by a newer vk-hub, which alone steers it");
        }
        // A node its rollout dispatched since the last step is under way: an abort holds.
        if let Some(rollout) = &row.rollout {
            let rollout = txn
                .open_table(ROLLOUTS)?
                .get(rollout.as_str())?
                .map(|g| decode::<RolloutRow>(g.value()))
                .transpose()?;
            crate::fleet_update::track_rollout(&mut row, rollout.as_ref());
        }
        let effects = crate::fleet_update::control(&mut row, action, actor, now)
            .map_err(anyhow::Error::msg)?;
        apply(&txn, id, &mut row, effects, actor, now)?;
        txn.open_table(FLEET_UPDATES)?
            .insert(id, encode(&row)?.as_slice())?;
        txn.commit().context("steering a fleet update")?;
        Ok(row)
    }

    /// Whether fleet update `id` runs and waits for the hub's update `attempt` to be asked for.
    pub fn fleet_hub_due(&self, id: &str, attempt: &str) -> Result<bool> {
        let txn = self.db.begin_read().context("starting a read")?;
        let Some(row) = txn
            .open_table(FLEET_UPDATES)?
            .get(id)?
            .map(|g| decode_plan(g.value()))
            .transpose()?
        else {
            return Ok(false);
        };
        Ok(row.state == PlanState::Running
            && matches!(&row.hub.status, MemberStatus::Updating { command, .. } if command == attempt))
    }

    /// Pause fleet update `id` at the hub's update `attempt`, which could not start: `why`.
    pub fn fail_fleet_hub(&self, id: &str, attempt: &str, why: &str, now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some(mut row) = txn
            .open_table(FLEET_UPDATES)?
            .get(id)?
            .map(|g| decode_plan(g.value()))
            .transpose()?
        else {
            return Ok(());
        };
        if !matches!(&row.hub.status, MemberStatus::Updating { command, .. } if command == attempt)
        {
            txn.abort().context("ending a read")?;
            return Ok(());
        }
        let effects = crate::fleet_update::hub_did_not_start(&mut row, why, now);
        apply(&txn, id, &mut row, effects, &actor(id), now)?;
        txn.open_table(FLEET_UPDATES)?
            .insert(id, encode(&row)?.as_slice())?;
        txn.commit().context("pausing a fleet update")
    }

    /// Advance fleet update `id` by one [`crate::fleet_update::step`] from `hub`, what the hub
    /// knows of itself, and `sessions`, the peers' live sessions, committing its state,
    /// commands and audit lines atomically. No member is judged late before `not_before`.
    pub fn advance_fleet_update(
        &self,
        id: &str,
        now: u64,
        not_before: u64,
        hub: &HubFacts,
        sessions: &dyn Sessions,
    ) -> Result<Advanced> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some(mut row) = txn
            .open_table(FLEET_UPDATES)?
            .get(id)?
            .map(|g| decode_plan(g.value()))
            .transpose()?
        else {
            txn.abort().context("ending a read")?;
            return Ok(Advanced::default());
        };
        let before = row.clone();
        let facts = facts(&txn, &row, hub, sessions, now)?;
        let effects = crate::fleet_update::step(&mut row, &facts, now, not_before);
        let advanced = apply(&txn, id, &mut row, effects, &actor(id), now)?;
        if row == before {
            txn.abort().context("ending a fleet update's read")?;
            return Ok(advanced);
        }
        txn.open_table(FLEET_UPDATES)?
            .insert(id, encode(&row)?.as_slice())?;
        txn.commit().context("advancing a fleet update")?;
        Ok(Advanced {
            changed: true,
            ..advanced
        })
    }

    /// Store `bytes` as fleet update `id`, unchecked, as another hub may have left it.
    #[cfg(test)]
    pub fn insert_raw_fleet_update(&self, id: &str, bytes: &[u8]) {
        let txn = self.db.begin_write().unwrap();
        txn.open_table(FLEET_UPDATES)
            .unwrap()
            .insert(id, bytes)
            .unwrap();
        txn.commit().unwrap();
    }
}

/// What `txn` says of `row`'s members at `now`, with `hub` and `sessions` from the hub: only
/// what a peer's live session sent counts.
fn facts(
    txn: &redb::WriteTransaction,
    row: &PlanRow,
    hub: &HubFacts,
    sessions: &dyn Sessions,
    now: u64,
) -> Result<Facts> {
    let mut facts = Facts {
        hub: hub.clone(),
        ..Facts::default()
    };
    // The command waited for, or else the last one issued: one finished late still counts.
    let command_of = |m: &crate::fleet_update::Member| {
        crate::fleet_update::command_of(&m.status)
            .or(m.last_command.as_deref())
            .map(str::to_string)
    };
    let gitlab = match &row.releases.gitlab {
        Some(sha) => release_in(txn, sha)?,
        None => None,
    };
    let relays = txn.open_table(RELAYS)?;
    let relay_commands = txn.open_table(RELAY_COMMANDS)?;
    for member in &row.relays {
        let Some(relay) = relays
            .get(member.id.as_str())?
            .map(|g| decode::<RelayRow>(g.value()))
            .transpose()?
        else {
            continue;
        };
        let command = match command_of(member) {
            Some(c) => relay_commands
                .get(format!("{}/{c}", member.id).as_str())?
                .map(|g| decode::<RelayCommandRow>(g.value()))
                .transpose()?
                .map(|r| CommandFacts {
                    live: r.updating(&relay, now),
                    outcome: r.outcome,
                    outcome_at: r.outcome_at,
                }),
            None => None,
        };
        let refusal = match relay.protocol {
            Some(v) if v < vk_hub_proto::gitlab::UPDATES => Some(format!(
                "relay {} speaks relay protocol version {v}, which takes no update",
                relay.hostname
            )),
            _ => gitlab
                .as_ref()
                .and_then(|r| crate::relays::update_refusal(&relay, r)),
        };
        let current =
            |tags: &[Option<u64>]| of_live_session(sessions, &member.id, relay.session, tags);
        facts.relays.insert(
            member.id.clone(),
            PeerFacts {
                connected: sessions.connected(&member.id),
                stale: !current(&[relay.inventory_session, relay.report_session]),
                version: relay.inventory.as_ref().map(|i| i.version.clone()),
                sha256: None,
                heartbeat_at: relay
                    .heartbeat_at
                    .filter(|_| current(&[relay.heartbeat_session])),
                heard_at: relay.heard_at,
                unhealthy: relay_unhealthy(&relay),
                refusal,
                command,
            },
        );
    }
    let registry = match &row.releases.registry {
        Some(sha) => release_in(txn, sha)?,
        None => None,
    };
    let registries = txn.open_table(REGISTRIES)?;
    let registry_commands = txn.open_table(REGISTRY_COMMANDS)?;
    for member in &row.registries {
        let Some(reg) = registries
            .get(member.id.as_str())?
            .map(|g| decode::<RegistryRow>(g.value()))
            .transpose()?
        else {
            continue;
        };
        let command = match command_of(member) {
            Some(c) => registry_commands
                .get(format!("{}/{c}", member.id).as_str())?
                .map(|g| decode::<RegistryCommandRow>(g.value()))
                .transpose()?
                .map(|r| CommandFacts {
                    live: r.updating(&reg, now),
                    outcome: r.outcome,
                    outcome_at: r.outcome_at,
                }),
            None => None,
        };
        let current =
            |tags: &[Option<u64>]| of_live_session(sessions, &member.id, reg.session, tags);
        facts.registries.insert(
            member.id.clone(),
            PeerFacts {
                connected: sessions.connected(&member.id),
                stale: !current(&[reg.inventory_session, reg.report_session]),
                version: reg.inventory.as_ref().map(|i| i.version.clone()),
                sha256: reg.inventory.as_ref().and_then(|i| i.sha256.clone()),
                heartbeat_at: reg
                    .heartbeat_at
                    .filter(|_| current(&[reg.heartbeat_session])),
                heard_at: reg.heard_at,
                unhealthy: Vec::new(),
                refusal: registry
                    .as_ref()
                    .and_then(|r| crate::registries::update_refusal(&reg, r)),
                command,
            },
        );
    }
    let nodes = txn.open_table(NODES)?;
    for member in &row.nodes {
        let Some(node) = nodes
            .get(member.id.as_str())?
            .map(|g| decode::<NodeRow>(g.value()))
            .transpose()?
        else {
            continue;
        };
        let versions = node.inventory.as_ref().map(|i| &i.versions);
        facts.nodes.insert(
            member.id.clone(),
            NodeFacts {
                connected: sessions.connected(&member.id),
                vk: versions.map(|v| v.vk.clone()),
                vk_sha256: versions.and_then(|v| v.vk_sha256.clone()),
                state: node.report.as_ref().and_then(|r| r.state),
                monitored_only: node.protocol.is_some_and(|v| v < vk_hub_proto::STEERING),
                stale: !node_current(sessions, &member.id, &node),
            },
        );
    }
    if let Some(rollout) = &row.rollout {
        facts.rollout = txn
            .open_table(ROLLOUTS)?
            .get(rollout.as_str())?
            .map(|g| decode::<RolloutRow>(g.value()))
            .transpose()?;
    }
    Ok(facts)
}

/// The names of relay `row`'s runners it reports unhealthy, or refused by GitLab.
pub fn relay_unhealthy(row: &RelayRow) -> Vec<String> {
    row.report
        .iter()
        .flat_map(|r| &r.runners)
        .filter(|r| matches!(r.state, RunnerState::Unhealthy | RunnerState::TokenRefused))
        .map(|r| r.name.clone())
        .collect()
}

/// Apply `effects` of fleet update `id`, `row`, inside `txn` as `actor` at `now`.
fn apply(
    txn: &redb::WriteTransaction,
    id: &str,
    row: &mut PlanRow,
    effects: Vec<Effect>,
    actor: &str,
    now: u64,
) -> Result<Advanced> {
    let mut out = Advanced::default();
    for effect in effects {
        match effect {
            Effect::Audit { subject, event } => {
                append_audit(txn, subject.as_deref(), actor, &event, now)?;
            }
            Effect::StartHub => {
                let Some(sha) = row.releases.hub.clone() else {
                    continue;
                };
                let attempt = crate::random_hex(vk_hub_proto::ID_BYTES)?;
                row.hub.status = MemberStatus::Updating {
                    command: attempt.clone(),
                    since: now,
                };
                row.hub.turn_at.get_or_insert(now);
                let event = format!(
                    "fleet update to {}: updating the hub to vk-hub {} (update {attempt})",
                    row.version, row.version
                );
                append_audit(txn, None, actor, &event, now)?;
                out.start_hub = Some((attempt, sha));
            }
            Effect::RestartHub { attempt } => {
                if let Some(sha) = row.releases.hub.clone() {
                    out.start_hub = Some((attempt, sha));
                }
            }
            Effect::Issue { phase, index } => {
                let Some(sha) = row.release(phase).map(str::to_string) else {
                    continue;
                };
                let Some(release) = release_in(txn, &sha)? else {
                    bail!("fleet update {id}'s release {sha} is gone");
                };
                let Some(member) = row_member(row, phase, index) else {
                    continue;
                };
                let member_id = member.id.clone();
                let issued = match phase {
                    Phase::Relays => insert_relay_command(
                        txn,
                        &member_id,
                        crate::relays::update_operation(&release),
                        None,
                        crate::relays::COMMAND_TTL,
                        actor,
                        now,
                    )
                    .map(|c| c.id),
                    _ => insert_registry_command(
                        txn,
                        &member_id,
                        crate::registries::update_operation(&release),
                        crate::registries::COMMAND_TTL,
                        actor,
                        now,
                    )
                    .map(|c| c.id),
                };
                match issued {
                    Ok(command) => {
                        if let Some(m) = row_member(row, phase, index) {
                            m.last_command = Some(command.clone());
                            m.status = MemberStatus::Updating {
                                command,
                                since: now,
                            };
                        }
                        out.issued.push(member_id);
                    }
                    Err(e) => {
                        let why = format!("its update could not be issued: {e:#}");
                        for effect in
                            crate::fleet_update::member_failed(row, phase, index, &why, now)
                        {
                            if let Effect::Audit { subject, event } = effect {
                                append_audit(txn, subject.as_deref(), actor, &event, now)?;
                            }
                        }
                    }
                }
            }
            Effect::Cancel {
                phase,
                member,
                command,
            } => {
                let key = format!("{member}/{command}");
                let expired = match phase {
                    Phase::Relays => super::relay_commands::expire_untaken(txn, &key, now)?,
                    _ => super::registries::expire_untaken(txn, &key, now)?,
                };
                let what = match expired {
                    Expired::Settled => continue,
                    Expired::Untaken => "not taken yet, expired",
                    Expired::Unanswered => "sent but not answered yet, expired unless taken",
                };
                let event = format!(
                    "fleet update to {}: update command {command}, {what}",
                    row.version
                );
                append_audit(txn, Some(&member), actor, &event, now)?;
            }
            Effect::StartRollout => {
                let nodes = txn.open_table(NODES)?;
                let mut chosen = Vec::new();
                for member in &row.nodes {
                    if member.status != MemberStatus::Pending {
                        continue;
                    }
                    let Some(node) = nodes
                        .get(member.id.as_str())?
                        .map(|g| decode::<NodeRow>(g.value()))
                        .transpose()?
                    else {
                        continue;
                    };
                    // Leave nodes already at or above the target out of the rollout.
                    let vk = node.inventory.as_ref().map(|i| i.versions.vk.as_str());
                    if crate::fleet_update::reached(vk, &row.version) {
                        continue;
                    }
                    chosen.push((
                        member.id.clone(),
                        node.hostname.clone(),
                        crate::rollout::profile(node.inventory.as_ref()),
                        node.inventory.as_ref().map(|i| i.versions.vk.clone()),
                    ));
                }
                drop(nodes);
                let Some(rollout) = row.rollout_row(chosen, actor, now) else {
                    continue;
                };
                let rollout_id = crate::random_hex(vk_hub_proto::ID_BYTES)?;
                insert_rollout(txn, &rollout_id, &rollout, actor)?;
                row.rollout = Some(rollout_id);
            }
            Effect::SteerRollout(action) => {
                let Some(rollout_id) = row.rollout.clone() else {
                    continue;
                };
                steer_rollout_in(txn, &rollout_id, action, actor, now)?;
            }
        }
    }
    Ok(out)
}

fn row_member(
    row: &mut PlanRow,
    phase: Phase,
    index: usize,
) -> Option<&mut crate::fleet_update::Member> {
    match phase {
        Phase::Relays => row.relays.get_mut(index),
        Phase::Registries => row.registries.get_mut(index),
        _ => None,
    }
}

/// Pause, resume or abort rollout `id` inside `txn` if its state lets it; audited as `actor`'s.
fn steer_rollout_in(
    txn: &redb::WriteTransaction,
    id: &str,
    action: RolloutAction,
    actor: &str,
    now: u64,
) -> Result<()> {
    let mut table = txn.open_table(ROLLOUTS)?;
    let Some(mut rollout) = table
        .get(id)?
        .map(|g| decode::<RolloutRow>(g.value()))
        .transpose()?
    else {
        return Ok(());
    };
    rollout.state = match (action, &rollout.state) {
        (RolloutAction::Pause, RolloutState::Running) => RolloutState::Paused {
            reason: format!("paused by {actor}"),
        },
        (RolloutAction::Resume, RolloutState::Paused { .. }) => RolloutState::Running,
        (RolloutAction::Abort, s) if s.active() => RolloutState::Aborted {
            reason: format!("aborted by {actor}"),
        },
        _ => return Ok(()),
    };
    table.insert(id, encode(&rollout)?.as_slice())?;
    drop(table);
    let event = format!(
        "{actor} {} rollout {}",
        action.done(),
        crate::rollout::short_id(id)
    );
    append_audit(txn, None, actor, &event, now)
}

/// Whether fleet update `row` is one this hub drives.
pub fn drives(row: &PlanRow) -> bool {
    row.format <= crate::fleet_update::FORMAT
        && (matches!(row.state, PlanState::Running | PlanState::Paused { .. }) || row.holds())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding the plan that holds reads no plan past it.
    #[test]
    fn the_holding_plan_is_found_without_reading_later_plans() {
        let db = Db::open_memory().unwrap();
        let later = serde_json::json!({
            "format": crate::fleet_update::FORMAT + 1, "version": "0.300.0", "created_at": 7,
            "created_by": "uid 0", "state": {"state": "running"},
        });
        db.insert_raw_fleet_update("00", &serde_json::to_vec(&later).unwrap());
        db.insert_raw_fleet_update("ff", b"not a plan");
        let (id, _) = db.fleet_update_holding().unwrap().unwrap();
        assert_eq!(id, "00");
    }

    /// A plan of a later format, whose state this hub cannot decode, is listed and holds every
    /// other update back rather than break both.
    #[test]
    fn a_plan_of_a_later_format_is_read_by_its_format_first() {
        let db = Db::open_memory().unwrap();
        let later = serde_json::json!({
            "format": crate::fleet_update::FORMAT + 1, "version": "0.300.0", "created_at": 7,
            "created_by": "uid 0", "state": {"state": "rolling_back"}, "phase": "beyond",
        });
        let txn = db.db.begin_write().unwrap();
        txn.open_table(FLEET_UPDATES)
            .unwrap()
            .insert("f9", serde_json::to_vec(&later).unwrap().as_slice())
            .unwrap();
        txn.commit().unwrap();
        let all = db.fleet_updates().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].1.version, "0.300.0");
        assert!(!drives(&all[0].1));
        let (id, held) = db.fleet_update_holding().unwrap().unwrap();
        assert_eq!((id.as_str(), held.state.name()), ("f9", "paused"));
        let e = db
            .steer_fleet_update("f9", Action::Abort, "uid 0", 8)
            .unwrap_err();
        assert!(format!("{e:#}").contains("newer vk-hub"), "{e:#}");
    }

    /// A release pin of a plan of a later format holds its release whatever else of the plan
    /// this hub cannot read, its other pins and its version among them.
    #[test]
    fn every_readable_pin_of_a_later_plan_holds_its_release() {
        let db = Db::open_memory().unwrap();
        let sha = "ab".repeat(32);
        let release = ReleaseRow {
            version: "0.300.0".into(),
            size: 1,
            signature: None,
            program: Some("vk".into()),
            added_at: 0,
            added_by: "uid 0".into(),
        };
        db.add_release(&sha, &release, "uid 0").unwrap();
        let later = serde_json::json!({
            "format": crate::fleet_update::FORMAT + 1, "version": {"major": 0},
            "created_at": "yesterday", "rollout": ["r1"],
            "releases": {"hub": {"sha256": "cd"}, "vk": sha},
        });
        let txn = db.db.begin_write().unwrap();
        txn.open_table(FLEET_UPDATES)
            .unwrap()
            .insert("f9", serde_json::to_vec(&later).unwrap().as_slice())
            .unwrap();
        txn.commit().unwrap();
        let e = db.remove_release(&sha, "uid 0", 1).unwrap_err();
        assert!(format!("{e:#}").contains("installs this release"), "{e:#}");
    }

    /// After a rollback, a newer hub's finished plan listed before its running one hides
    /// neither the running plan's pins nor its rollout.
    #[test]
    fn every_later_plan_keeps_its_pins_and_rollout() {
        let db = Db::open_memory().unwrap();
        let sha = "ab".repeat(32);
        let release = ReleaseRow {
            version: "0.300.0".into(),
            size: 1,
            signature: None,
            program: Some("vk-registry".into()),
            added_at: 0,
            added_by: "uid 0".into(),
        };
        db.add_release(&sha, &release, "uid 0").unwrap();
        let later = |version: &str, releases, rollout: Option<&str>| {
            serde_json::to_vec(&serde_json::json!({
                "format": crate::fleet_update::FORMAT + 1, "version": version,
                "created_at": 7, "releases": releases, "rollout": rollout,
            }))
            .unwrap()
        };
        let txn = db.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(FLEET_UPDATES).unwrap();
            let done = later("0.299.0", serde_json::json!({"vk": "cd".repeat(32)}), None);
            table.insert("a1", done.as_slice()).unwrap();
            let running = later("0.300.0", serde_json::json!({"registry": sha}), Some("r2"));
            table.insert("b2", running.as_slice()).unwrap();
        }
        txn.commit().unwrap();
        let e = db.remove_release(&sha, "uid 0", 1).unwrap_err();
        assert!(format!("{e:#}").contains("installs this release"), "{e:#}");
        let e = db
            .steer_rollout("r2", RolloutAction::Pause, "uid 0", 2)
            .unwrap_err();
        assert!(format!("{e:#}").contains("fleet update b2"), "{e:#}");
    }
}
