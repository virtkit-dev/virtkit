//! GitLab relay commands — updates, runner additions and removals — and their outcomes,
//! stored like registry commands ([`super::registries`]). Commands are sent once per session
//! until answered and kept a month after settling. [`Operation::without_token`] removes
//! runner tokens before storage.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use vk_hub_proto::gitlab::{Command, Inventory, Operation, Report, RunnerFailure, RunnerSource};
use vk_hub_proto::{CommandAck, Outcome, UpdatePhase};

use super::approvals::REJECTED_GITLABS;
use super::gitlabs::GITLABS;
use super::policy::add_runner_lane;
use super::relays::{RELAYS, RelayRow, Servers};
use super::{
    COMMAND_KEEP, Db, NotEnrolled, append_audit, decode, display_safe_outcome, encode, outcome_text,
};
use crate::policy::Lane;

/// Key: `<relay ID>/<command ID>`. Value: JSON [`RelayCommandRow`].
pub(super) const RELAY_COMMANDS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("relay_commands");

/// A command issued to a relay, and what the relay last said it came to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayCommandRow {
    pub command: Command,
    pub issued_at: u64,
    /// Issue order among the relay's commands, whatever the clock did.
    pub seq: u64,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    #[serde(default)]
    pub outcome_at: Option<u64>,
    /// For an [`Operation::AddRunner`] done, the runner's GitLab ID, as the relay's inventory
    /// gave it when the relay acked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<u64>,
    /// Requested [`Lane`] for an [`Operation::AddRunner`], with runner ID 0 until GitLab
    /// supplies it. [`add_runner_lane`] decodes the JSON then, so a lane from a newer
    /// hub leaves the command row readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<serde_json::Value>,
    /// For an accepted command, how many reports its relay had sent by then
    /// ([`RelayRow::reports`]); `None` under a hub that counted none, before the first counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_after: Option<u64>,
    /// Whether a session has taken it to send: from then on the relay may have taken it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delivered: bool,
    /// For an update, the `vk-gitlab` version the relay reported when it was issued
    /// ([`super::update_delivery`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_on: Option<String>,
    /// Whether its outcome is the hub's say, not the relay's: the relay's own answer, should it
    /// have taken the command after all, replaces it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_hub: bool,
}

impl RelayCommandRow {
    /// Still to be delivered or finished.
    fn pending(&self) -> bool {
        matches!(self.outcome, None | Some(Outcome::Accepted))
    }

    /// Still to deliver or finish, and not past an expiry the relay never answered.
    fn live(&self, now: u64) -> bool {
        self.pending() && (self.outcome.is_some() || self.command.expires_at > now)
    }

    /// What the hub set, not the relay: [`RunnerFailure::TokenLost`]. A relay's ack replaces it.
    fn token_lost(&self) -> bool {
        self.outcome
            .as_ref()
            .and_then(RunnerFailure::of)
            .is_some_and(|f| f == RunnerFailure::TokenLost)
    }

    /// An update sent and not answered yet, whatever its expiry: the relay may have taken
    /// it before an abort moved its expiry, and answers it when sent again.
    fn unanswered_update(&self) -> bool {
        self.delivered
            && self.outcome.is_none()
            && matches!(self.command.op, Operation::Update { .. })
    }

    /// [`RelayCommandRow::live`], and an update to release `sha256`.
    pub(super) fn updates_to(&self, sha256: &str, now: u64) -> bool {
        self.live(now)
            && matches!(&self.command.op, Operation::Update { sha256: s, .. } if s == sha256)
    }

    /// An unanswered update remains under way until expiry, or until answered if sent.
    /// An accepted update blocks another until a later report omits it or shows it has
    /// stopped running, including after a restart.
    pub(super) fn updating(&self, relay: &RelayRow, now: u64) -> bool {
        if !matches!(self.command.op, Operation::Update { .. })
            || !(self.live(now) || self.unanswered_update())
        {
            return false;
        }
        match self.outcome {
            // One accepted under a hub that kept no count waits for the relay's first report
            // since.
            Some(Outcome::Accepted) => {
                self.accepted_after.unwrap_or(0) == relay.reports
                    || relay
                        .report
                        .as_ref()
                        .and_then(|r| r.update.as_ref())
                        .is_some_and(|u| {
                            u.command == self.command.id
                                && matches!(
                                    u.phase,
                                    UpdatePhase::Draining
                                        | UpdatePhase::Downloading
                                        | UpdatePhase::Validating
                                )
                        })
            }
            _ => true,
        }
    }

    /// Why `op`, a runner command, cannot be issued beside this one: a runner command for the
    /// same name still under way, or for a removal, a removal of the same runner not failed.
    fn blocks(&self, op: &Operation, now: u64) -> Option<String> {
        let name_of = |op: &Operation| match op {
            Operation::AddRunner { name, .. } | Operation::RemoveRunner { name, .. } => {
                Some(name.clone())
            }
            Operation::Update { .. } => None,
        };
        let (Some(ours), Some(theirs)) = (name_of(op), name_of(&self.command.op)) else {
            return None;
        };
        if ours == theirs && self.live(now) {
            return Some(format!(
                "runner {ours} has a command in progress (command {}); wait for it to end",
                self.command.id
            ));
        }
        if let (
            Operation::RemoveRunner { command: ours, .. },
            Operation::RemoveRunner {
                command: theirs, ..
            },
        ) = (op, &self.command.op)
            && ours == theirs
            && matches!(self.outcome, Some(Outcome::Done))
        {
            return Some(format!(
                "runner {} is being removed already (command {})",
                name_of(op).unwrap_or_default(),
                self.command.id
            ));
        }
        None
    }

    /// Settled more than `keep` before `now`.
    fn settled_before(&self, now: u64, keep: u64) -> bool {
        let settled_at = match &self.outcome {
            Some(Outcome::Accepted) => return false,
            Some(_) => self.outcome_at.unwrap_or(self.issued_at),
            None => self.command.expires_at,
        };
        now.saturating_sub(settled_at) > keep
    }
}

/// `(start, end)` of relay `id`'s commands' keys.
pub(super) fn command_range(id: &str) -> (String, String) {
    (format!("{id}/"), format!("{id}0"))
}

/// What [`expire_untaken`] did of a relay's or a registry's command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expired {
    /// Answered or expired already: nothing.
    Settled,
    /// Never sent: it never will be.
    Untaken,
    /// Sent, and not answered yet: sent again, it is refused unless the peer took it.
    Unanswered,
}

/// Expire an unanswered relay command now. One sent already may have been taken: it is under
/// way until the relay answers it.
pub(super) fn expire_untaken(txn: &redb::WriteTransaction, key: &str, now: u64) -> Result<Expired> {
    let mut table = txn.open_table(RELAY_COMMANDS)?;
    let Some(mut row) = table
        .get(key)?
        .map(|g| decode::<RelayCommandRow>(g.value()))
        .transpose()?
    else {
        return Ok(Expired::Settled);
    };
    if row.outcome.is_some() {
        return Ok(Expired::Settled);
    }
    let delivered = row.delivered;
    if row.command.expires_at > now {
        row.command.expires_at = now;
        table.insert(key, encode(&row)?.as_slice())?;
    } else if !delivered {
        return Ok(Expired::Settled);
    }
    Ok(if delivered {
        Expired::Unanswered
    } else {
        Expired::Untaken
    })
}

/// Return live commands ([`RelayCommandRow::live`]) and previously sent, unanswered updates in
/// requested order. Read and mark them sent in one write so a resend uses any expiry set
/// by an abort. Apply [`super::update_delivery`] before sending an unanswered update.
/// The two flags report whether any command was newly marked or any update refused.
fn take_to_send(
    txn: &redb::WriteTransaction,
    id: &str,
    session: Option<u64>,
    ids: &[String],
    now: u64,
) -> Result<(Vec<Command>, bool, bool)> {
    let running = txn
        .open_table(RELAYS)?
        .get(id)?
        .map(|g| decode::<RelayRow>(g.value()))
        .transpose()?
        .filter(|r| super::of_session(r.inventory_session, session))
        .and_then(|r| r.inventory)
        .map(|i| i.version);
    let mut table = txn.open_table(RELAY_COMMANDS)?;
    let (mut out, mut marked, mut refused) = (Vec::new(), false, false);
    for command in ids {
        let key = format!("{id}/{command}");
        let Some(mut row) = table
            .get(key.as_str())?
            .map(|g| decode::<RelayCommandRow>(g.value()))
            .transpose()?
        else {
            continue;
        };
        if !(row.live(now) || row.unanswered_update()) {
            continue;
        }
        if let (Operation::Update { version, .. }, None) = (&row.command.op, &row.outcome) {
            let program = "vk-gitlab";
            match super::update_delivery(
                version,
                row.issued_on.as_deref(),
                running.as_deref(),
                program,
            ) {
                super::Delivery::Send => {}
                super::Delivery::Hold => continue,
                super::Delivery::Withhold(reason) => {
                    settle_by_hub(txn, id, &mut row, Outcome::Refused { reason }, now)?;
                    table.insert(key.as_str(), encode(&row)?.as_slice())?;
                    (marked, refused) = (true, true);
                    continue;
                }
            }
        }
        if !row.delivered {
            row.delivered = true;
            table.insert(key.as_str(), encode(&row)?.as_slice())?;
            marked = true;
        }
        out.push(row.command);
    }
    Ok((out, marked, refused))
}

/// Give relay `id`'s command `row` the hub's `outcome`, audited; the caller stores it.
fn settle_by_hub(
    txn: &redb::WriteTransaction,
    id: &str,
    row: &mut RelayCommandRow,
    outcome: Outcome,
    now: u64,
) -> Result<()> {
    let outcome = display_safe_outcome(outcome);
    let event = format!(
        "command {} ({}): {}",
        row.command.id,
        relay_operation_name(&row.command.op),
        outcome_text(&outcome)
    );
    row.outcome = Some(outcome);
    row.outcome_at = Some(now);
    row.by_hub = true;
    append_audit(txn, Some(id), "hub", &event, now)
}

/// Settle relay `id`'s updates sent and unanswered that its session on relay protocol `version`
/// can neither be sent again nor answer: failed, as the hub's say. Whether any was.
pub(super) fn settle_unanswerable(
    txn: &redb::WriteTransaction,
    id: &str,
    version: u32,
    now: u64,
) -> Result<bool> {
    let mut table = txn.open_table(RELAY_COMMANDS)?;
    let (start, end) = command_range(id);
    let mut lost = Vec::new();
    for entry in table.range(start.as_str()..end.as_str())? {
        let (key, value) = entry?;
        let row = decode::<RelayCommandRow>(value.value())?;
        if row.unanswered_update() && row.command.op.min_version() > version {
            lost.push((key.value().to_string(), row));
        }
    }
    for (key, row) in &mut lost {
        let message = format!(
            "lost: the relay came back on relay protocol {version}, which cannot answer it"
        );
        settle_by_hub(txn, id, row, Outcome::Failed { message }, now)?;
        table.insert(key.as_str(), encode(row)?.as_slice())?;
    }
    Ok(!lost.is_empty())
}

/// Issue and audit a relay command in `txn`. See [`Db::issue_relay_command_with_lane`].
pub(super) fn insert_relay_command(
    txn: &redb::WriteTransaction,
    id: &str,
    op: Operation,
    lane: Option<&Lane>,
    ttl: Duration,
    actor: &str,
    now: u64,
) -> Result<Command> {
    if lane.is_some() && !matches!(op, Operation::AddRunner { .. }) {
        bail!("only a runner added carries a lane");
    }
    let lane = lane.map(serde_json::to_value).transpose()?;
    let Some(relay) = txn
        .open_table(RELAYS)?
        .get(id)?
        .map(|g| decode::<RelayRow>(g.value()))
        .transpose()?
    else {
        return Err(NotEnrolled(id.to_string()).into());
    };
    let command = Command {
        id: crate::random_hex(vk_hub_proto::ID_BYTES)?,
        expires_at: now.saturating_add(ttl.as_secs()),
        op: op.without_token(),
    };
    let issued_on = match &command.op {
        Operation::Update { .. } => relay.inventory.as_ref().map(|i| i.version.clone()),
        _ => None,
    };
    {
        let awaited = super::fleet_update::awaited(txn, id)?;
        let mut table = txn.open_table(RELAY_COMMANDS)?;
        let (start, end) = command_range(id);
        table.retain_in(start.as_str()..end.as_str(), |_, value| {
            decode::<RelayCommandRow>(value).map_or(true, |r| {
                awaited.contains(&r.command.id) || !r.settled_before(now, COMMAND_KEEP)
            })
        })?;
        let mut seq = 0;
        for entry in table.range(start.as_str()..end.as_str())? {
            let row = decode::<RelayCommandRow>(entry?.1.value())?;
            seq = seq.max(row.seq.saturating_add(1));
            if matches!(command.op, Operation::Update { .. }) && row.updating(&relay, now) {
                bail!(
                    "relay {id} has an update in progress (command {}); wait for it to end",
                    row.command.id
                );
            }
            if let Some(why) = row.blocks(&command.op, now) {
                bail!("{why}");
            }
        }
        let row = RelayCommandRow {
            command: command.clone(),
            issued_at: now,
            seq,
            outcome: None,
            outcome_at: None,
            runner_id: None,
            lane,
            accepted_after: None,
            delivered: false,
            issued_on,
            by_hub: false,
        };
        let key = format!("{id}/{}", command.id);
        table.insert(key.as_str(), encode(&row)?.as_slice())?;
    }
    let event = format!(
        "{actor} issued {} to relay {id} (command {})",
        relay_operation_name(&command.op),
        command.id
    );
    append_audit(txn, Some(id), actor, &event, now)?;
    Ok(command)
}

/// A short name for an operation, for the audit log and listings.
pub fn relay_operation_name(op: &Operation) -> String {
    match op {
        Operation::Update { version, .. } => format!("update to vk-gitlab {version}"),
        Operation::AddRunner { name, .. } => format!("add runner {name}"),
        Operation::RemoveRunner {
            name, runner_id, ..
        } => format!("remove runner {name} (GitLab runner {runner_id})"),
    }
}

impl Db {
    /// Issue `op` to relay `id`, valid for `ttl`, audited as `actor`'s, and kept without its
    /// token; `issued` sees the command before the write commits. An update is refused while
    /// another is under way, a runner command while another for the same name is, and a
    /// removal of a runner already being removed. Settled commands older than a month go in
    /// the same write.
    pub fn issue_relay_command(
        &self,
        id: &str,
        op: Operation,
        ttl: Duration,
        actor: &str,
        now: u64,
        issued: impl FnOnce(&Command),
    ) -> Result<Command> {
        self.issue_relay_command_with_lane(id, op, None, ttl, actor, now, issued)
    }

    /// Issue a relay command with an optional lane for [`Operation::AddRunner`]. See
    /// [`RelayCommandRow::lane`] for when the hub applies it.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_relay_command_with_lane(
        &self,
        id: &str,
        op: Operation,
        lane: Option<&Lane>,
        ttl: Duration,
        actor: &str,
        now: u64,
        issued: impl FnOnce(&Command),
    ) -> Result<Command> {
        let txn = self.db.begin_write().context("starting a write")?;
        if matches!(op, Operation::Update { .. }) {
            super::fleet_update::refuse_held(&txn)?;
        }
        let command = insert_relay_command(&txn, id, op, lane, ttl, actor, now)?;
        issued(&command);
        txn.commit().context("issuing a command")?;
        Ok(command)
    }

    /// Relay `id`'s commands still to deliver or finish, and updates sent and unanswered, in
    /// issue order.
    pub fn pending_relay_commands(&self, id: &str, now: u64) -> Result<Vec<Command>> {
        Ok(self
            .relay_commands(id)?
            .into_iter()
            .filter(|r| r.live(now) || r.unanswered_update())
            .map(|r| r.command)
            .collect())
    }

    /// [`Db::take_relay_session_commands`] for no session the hub numbered.
    #[cfg(test)]
    pub fn take_relay_commands(&self, id: &str, ids: &[String], now: u64) -> Result<Vec<Command>> {
        Ok(self.take_relay_session_commands(id, None, ids, now)?.0)
    }

    /// [`take_to_send`] in a write of its own: the commands to send, and whether any was
    /// refused.
    pub fn take_relay_session_commands(
        &self,
        id: &str,
        session: Option<u64>,
        ids: &[String],
        now: u64,
    ) -> Result<(Vec<Command>, bool)> {
        let txn = self.db.begin_write().context("starting a write")?;
        let (out, marked, refused) = take_to_send(&txn, id, session, ids, now)?;
        if marked {
            txn.commit().context("taking commands to send")?;
        } else {
            txn.abort().context("ending a read")?;
        }
        Ok((out, refused))
    }

    /// Every command kept for relay `id`, oldest first.
    pub fn relay_commands(&self, id: &str) -> Result<Vec<RelayCommandRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(RELAY_COMMANDS)?;
        let (start, end) = command_range(id);
        let mut rows = Vec::new();
        for entry in table.range(start.as_str()..end.as_str())? {
            rows.push(decode::<RelayCommandRow>(entry?.1.value())?);
        }
        rows.sort_by_key(|r| (r.seq, r.issued_at));
        Ok(rows)
    }

    /// Store and audit relay `id`'s outcome for command `ack.id`, with an added runner's
    /// GitLab ID from its inventory and the lane asked for with it ([`add_runner_lane`]).
    /// Return `false` for duplicates, unknown commands and acknowledgements after a final
    /// outcome, except the hub's ([`RunnerFailure::TokenLost`], [`RelayCommandRow::by_hub`]):
    /// the relay's ack overrides the hub's conclusion.
    #[cfg(test)]
    pub fn record_relay_ack(&self, id: &str, ack: &CommandAck, now: u64) -> Result<bool> {
        Ok(self
            .record_relay_session_ack(id, None, ack, now)?
            .unwrap_or(false))
    }

    /// [`Db::record_relay_ack`] of an ack sent in `session`: `None`, storing nothing, when a
    /// newer session is recorded ([`super::of_session`]); the relay sends it again in that one.
    pub fn record_relay_session_ack(
        &self,
        id: &str,
        session: Option<u64>,
        ack: &CommandAck,
        now: u64,
    ) -> Result<Option<bool>> {
        let key = format!("{id}/{}", ack.id);
        let outcome = display_safe_outcome(ack.outcome.clone());
        let txn = self.db.begin_write().context("starting a write")?;
        let relay = txn
            .open_table(RELAYS)?
            .get(id)?
            .map(|g| decode::<RelayRow>(g.value()))
            .transpose()?;
        if !super::of_session(relay.as_ref().and_then(|r| r.session), session) {
            txn.abort().context("dropping a write")?;
            return Ok(None);
        }
        let inventory = relay.as_ref().and_then(|r| r.inventory.clone());
        let news = {
            let mut table = txn.open_table(RELAY_COMMANDS)?;
            let row = table
                .get(key.as_str())?
                .map(|g| decode::<RelayCommandRow>(g.value()))
                .transpose()?;
            match row {
                Some(mut row)
                    if (row.pending() || row.token_lost() || row.by_hub)
                        && row.outcome.as_ref() != Some(&outcome) =>
                {
                    row.outcome = Some(outcome.clone());
                    row.outcome_at = Some(now);
                    row.by_hub = false;
                    if outcome == Outcome::Accepted {
                        row.accepted_after = relay.as_ref().map(|r| r.reports);
                    }
                    if outcome == Outcome::Done
                        && matches!(row.command.op, Operation::AddRunner { .. })
                    {
                        row.runner_id = added_runner(inventory.as_ref(), &row.command.id);
                    }
                    table.insert(key.as_str(), encode(&row)?.as_slice())?;
                    Some(row)
                }
                _ => None,
            }
        };
        let Some(row) = news else {
            txn.abort().context("dropping a write")?;
            return Ok(Some(false));
        };
        let mut event = format!(
            "command {} ({}): {}",
            row.command.id,
            relay_operation_name(&row.command.op),
            outcome_text(&outcome)
        );
        if let Some(runner_id) = row.runner_id {
            event.push_str(&format!(", GitLab runner {runner_id}"));
        }
        append_audit(&txn, Some(id), "relay", &event, now)?;
        let bound = bound_gitlab(&txn, relay.as_ref())?;
        apply_lane(&txn, bound.as_deref(), &row, now)?;
        txn.commit().context("recording an ack")?;
        Ok(Some(true))
    }

    /// Settle what relay `id`'s session's first `report` shows the hub lost track of. An
    /// accepted update it does not name failed: no final ack will come, and leaving it live
    /// would resend it every session and retain its release; later reports can arrive between
    /// acceptance and start, so only the first establishes that. A runner added on the hub the
    /// relay never accepted, whose token `holds` says the hub no longer has, failed
    /// [`RunnerFailure::TokenLost`], unless the relay's `inventory` names it; the relay's ack
    /// of it, if it took it after all, replaces that. Check `current` inside the write to
    /// reject a superseded session's report. Return whether anything was settled.
    pub fn settle_lost_relay_commands(
        &self,
        id: &str,
        report: &Report,
        now: u64,
        holds: impl Fn(&str) -> bool,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let named = report.update.as_ref().map(|u| u.command.as_str());
        let unreported = Outcome::Failed {
            message: "the relay no longer reports this update".to_string(),
        };
        let txn = self.db.begin_write().context("starting a write")?;
        if !current() {
            txn.abort().context("dropping a write")?;
            return Ok(false);
        }
        let inventory = txn
            .open_table(RELAYS)?
            .get(id)?
            .map(|g| decode::<RelayRow>(g.value()))
            .transpose()?
            .and_then(|r| r.inventory);
        let mut settled = Vec::new();
        {
            let mut table = txn.open_table(RELAY_COMMANDS)?;
            let (start, end) = command_range(id);
            for entry in table.range(start.as_str()..end.as_str())? {
                let (key, value) = entry?;
                let row = decode::<RelayCommandRow>(value.value())?;
                let lost = match &row.command.op {
                    Operation::Update { .. } => (row.outcome == Some(Outcome::Accepted)
                        && named != Some(row.command.id.as_str()))
                    .then(|| unreported.clone()),
                    Operation::AddRunner { .. } => (row.outcome.is_none()
                        && row.live(now)
                        && !holds(&row.command.id)
                        && added_runner(inventory.as_ref(), &row.command.id).is_none())
                    .then(|| RunnerFailure::TokenLost.outcome()),
                    Operation::RemoveRunner { .. } => None,
                };
                if let Some(outcome) = lost {
                    settled.push((key.value().to_string(), row, outcome));
                }
            }
            for (key, row, outcome) in &mut settled {
                row.outcome = Some(outcome.clone());
                row.outcome_at = Some(now);
                table.insert(key.as_str(), encode(row)?.as_slice())?;
            }
        }
        if settled.is_empty() {
            txn.abort().context("dropping a write")?;
            return Ok(false);
        }
        for (_, row, outcome) in &settled {
            let event = format!(
                "command {} ({}): {}",
                row.command.id,
                relay_operation_name(&row.command.op),
                outcome_text(outcome)
            );
            append_audit(&txn, Some(id), "hub", &event, now)?;
        }
        txn.commit().context("settling lost commands")?;
        Ok(true)
    }

    /// Record and audit GitLab IDs from relay `id`'s inventory for adds acknowledged done
    /// before the inventory named them, adding the lanes asked for with them. Return whether
    /// any ID was recorded.
    pub fn record_added_runners(&self, id: &str, now: u64) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a write")?;
        let relay = txn
            .open_table(RELAYS)?
            .get(id)?
            .map(|g| decode::<RelayRow>(g.value()))
            .transpose()?;
        let inventory = relay.as_ref().and_then(|r| r.inventory.clone());
        let mut taken = Vec::new();
        {
            let mut table = txn.open_table(RELAY_COMMANDS)?;
            let (start, end) = command_range(id);
            for entry in table.range(start.as_str()..end.as_str())? {
                let (key, value) = entry?;
                let mut row = decode::<RelayCommandRow>(value.value())?;
                if matches!(row.command.op, Operation::AddRunner { .. })
                    && row.outcome == Some(Outcome::Done)
                    && row.runner_id.is_none()
                    && let Some(runner_id) = added_runner(inventory.as_ref(), &row.command.id)
                {
                    row.runner_id = Some(runner_id);
                    taken.push((key.value().to_string(), row));
                }
            }
            for (key, row) in &taken {
                table.insert(key.as_str(), encode(row)?.as_slice())?;
            }
        }
        if taken.is_empty() {
            txn.abort().context("dropping a write")?;
            return Ok(false);
        }
        let bound = bound_gitlab(&txn, relay.as_ref())?;
        for (_, row) in &taken {
            let event = format!(
                "command {} ({}): GitLab runner {}",
                row.command.id,
                relay_operation_name(&row.command.op),
                row.runner_id.unwrap_or_default()
            );
            append_audit(&txn, Some(id), "relay", &event, now)?;
            apply_lane(&txn, bound.as_deref(), row, now)?;
        }
        txn.commit().context("recording added runners")?;
        Ok(true)
    }

    /// Whether relay `id` has a live update to release `sha256`: what its download is
    /// allowed for.
    pub fn relay_updating_to(&self, id: &str, sha256: &str, now: u64) -> Result<bool> {
        Ok(self
            .relay_commands(id)?
            .iter()
            .any(|r| r.updates_to(sha256, now)))
    }
}

/// The name of the approved instance `relay` is bound to now, if any.
fn bound_gitlab(txn: &redb::WriteTransaction, relay: Option<&RelayRow>) -> Result<Option<String>> {
    let Some(relay) = relay else {
        return Ok(None);
    };
    let servers = Servers::read_from(
        &txn.open_table(GITLABS)?,
        &txn.open_table(REJECTED_GITLABS)?,
    )?;
    Ok(servers.relay_status(relay).and_then(|s| s.name))
}

/// Add the lane `row` asked for, once its runner's GitLab ID is known, for `bound`, the
/// instance the relay is bound to now ([`add_runner_lane`]).
fn apply_lane(
    txn: &redb::WriteTransaction,
    bound: Option<&str>,
    row: &RelayCommandRow,
    now: u64,
) -> Result<()> {
    let (Some(runner_id), Some(lane)) = (row.runner_id, &row.lane) else {
        return Ok(());
    };
    add_runner_lane(txn, lane, bound, runner_id, &row.command.id, now)
}

/// The GitLab ID of the runner `inventory` says command `command` added.
fn added_runner(inventory: Option<&Inventory>, command: &str) -> Option<u64> {
    inventory?
        .runners
        .iter()
        .find(|r| r.source == RunnerSource::Hub && r.command.as_deref() == Some(command))?
        .runner_id
}

#[cfg(test)]
mod tests {
    use vk_hub_proto::UpdateProgress;

    use super::*;
    use crate::store::{RelayEnrollment, RelayWrite, TokenKind};

    fn relay(db: &Db) -> String {
        let (token, _) = db
            .create_token_for(TokenKind::Gitlab, Duration::from_secs(60), None, "u", 1)
            .unwrap();
        let RelayEnrollment::Enrolled { id } = db
            .enroll_relay(&token, &"ab".repeat(32), "relay-1", "peer p", 1)
            .unwrap()
        else {
            panic!("not enrolled");
        };
        id
    }

    fn update(sha256: &str) -> Operation {
        Operation::Update {
            version: "0.102.0".into(),
            sha256: sha256.into(),
            size: 1,
            signature: None,
        }
    }

    const DAY: Duration = Duration::from_secs(86_400);

    /// Apply the lane once, whether inventory arrives before or after the ack, including
    /// a late ack after [`RunnerFailure::TokenLost`]. Skipping a lane still records the
    /// runner ID and the reason. Unknown lane fields leave the command row readable.
    #[test]
    fn an_added_runner_s_lane_joins_the_policy_once_its_id_is_known() {
        use vk_hub_proto::gitlab::{Runner, RunnerPlacement, RunnerToken};

        use crate::policy::{Lane, LaneId};
        use crate::store::RelayWrite;

        let db = Db::open_memory().unwrap();
        let url = "https://gitlab.example.com";
        db.add_gitlab("gl", url, "u", 1).unwrap();
        let id = relay(&db);
        let mut inventory = Inventory {
            server: vk_hub_proto::gitlab::Server {
                url: url.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        db.record_relay(&id, RelayWrite::Inventory(inventory.clone()), 1)
            .unwrap();
        let lane = |gitlab: &str, pool: &str| Lane {
            pools: vec![pool.into()],
            ..Lane::new(&LaneId::Runner {
                gitlab: gitlab.into(),
                id: 0,
            })
        };
        let add = |name: &str, lane: &Lane| {
            let op = Operation::AddRunner {
                name: name.into(),
                token: RunnerToken::default(),
                placement: RunnerPlacement::default(),
                limit: None,
                request_concurrency: 1,
            };
            db.issue_relay_command_with_lane(&id, op, Some(lane), DAY, "alice", 2, |_| {})
                .unwrap()
        };
        let report = |inventory: &mut Inventory, name: &str, gl_id: u64, command: &Command| {
            inventory.runners.push(Runner {
                name: name.into(),
                runner_id: Some(gl_id),
                source: RunnerSource::Hub,
                command: Some(command.id.clone()),
                ..Runner::default()
            });
            db.record_relay(&id, RelayWrite::Inventory(inventory.clone()), 3)
                .unwrap();
        };
        let put = |row: &RelayCommandRow| {
            let txn = db.db.begin_write().unwrap();
            let key = format!("{id}/{}", row.command.id);
            (txn.open_table(RELAY_COMMANDS).unwrap())
                .insert(key.as_str(), encode(row).unwrap().as_slice())
                .unwrap();
            txn.commit().unwrap();
        };
        let done = |command: &Command| CommandAck {
            id: command.id.clone(),
            outcome: Outcome::Done,
        };
        let pools = |gl_id: u64| {
            (db.capacity_policy().unwrap().runner("gl", gl_id)).map(|l| l.pools.clone())
        };
        let audited = |what: &str| {
            (db.audits(None, 100).unwrap().iter())
                .any(|a| a.actor == "hub" && a.event.contains(what))
        };

        // Only an add carries a lane.
        assert!(
            db.issue_relay_command_with_lane(
                &id,
                update(&"cd".repeat(32)),
                Some(&lane("gl", "ci")),
                DAY,
                "alice",
                2,
                |_| {}
            )
            .is_err()
        );

        // Named by the inventory when acked: added with the ack, once.
        let a = add("a", &lane("gl", "ci"));
        report(&mut inventory, "a", 7, &a);
        assert!(db.record_relay_ack(&id, &done(&a), 4).unwrap());
        assert_eq!(pools(7), Some(vec!["ci".to_string()]));
        assert!(audited("lanes: runner gl/7") && audited(&format!("added by command {}", a.id)));
        assert!(!db.record_added_runners(&id, 5).unwrap());
        assert!(!db.record_relay_ack(&id, &done(&a), 5).unwrap());

        // A runner with a lane already keeps it.
        let mut policy = db.capacity_policy().unwrap();
        let digest = policy.digest().unwrap();
        policy.lanes.push(Lane {
            pools: vec!["kept".into()],
            ..Lane::new(&LaneId::Runner {
                gitlab: "gl".into(),
                id: 8,
            })
        });
        assert!(
            db.replace_capacity_policy_if(&policy, &digest, "u", 5)
                .unwrap()
        );
        let b = add("b", &lane("gl", "ci"));
        assert!(db.record_relay_ack(&id, &done(&b), 6).unwrap());
        report(&mut inventory, "b", 8, &b);
        assert!(db.record_added_runners(&id, 6).unwrap());
        assert_eq!(pools(8), Some(vec!["kept".to_string()]));
        assert!(
            audited("lane of runner gl/8, added by command ")
                && audited("not added: the runner has a lane")
        );

        // Asked for another instance than the relay's now: not added.
        let c = add("c", &lane("other", "ci"));
        report(&mut inventory, "c", 9, &c);
        assert!(db.record_relay_ack(&id, &done(&c), 7).unwrap());
        assert!(db.capacity_policy().unwrap().runner("other", 9).is_none());
        assert!(audited("not added: the relay is now bound to gl"));

        // Refused by the policy, here for a lane stored with no weight: audited, the ID
        // recorded all the same.
        let d = add("d", &lane("gl", "ci"));
        let mut row = db.relay_commands(&id).unwrap().pop().unwrap();
        assert_eq!(row.command.id, d.id);
        let mut bad = lane("gl", "ci");
        bad.weight = 0;
        row.lane = Some(serde_json::to_value(&bad).unwrap());
        put(&row);
        report(&mut inventory, "d", 11, &d);
        assert!(db.record_relay_ack(&id, &done(&d), 8).unwrap());
        assert!(db.capacity_policy().unwrap().runner("gl", 11).is_none());
        assert!(audited(&format!(
            "lane of runner gl/11, added by command {}, not added: ",
            d.id
        )));
        let row = db.relay_commands(&id).unwrap().pop().unwrap();
        assert_eq!(row.runner_id, Some(11));

        // Failed for a lost token, then acked after all: added.
        let e = add("e", &lane("gl", "late"));
        let first = Report::default();
        assert!(
            db.settle_lost_relay_commands(&id, &first, 9, |_| false, || true)
                .unwrap()
        );
        report(&mut inventory, "e", 12, &e);
        assert!(db.record_relay_ack(&id, &done(&e), 10).unwrap());
        assert_eq!(pools(12), Some(vec!["late".to_string()]));

        // A lane with fields this hub lacks: the row reads, the lane is not added.
        let f = add("f", &lane("gl", "ci"));
        let mut value =
            serde_json::to_value(db.relay_commands(&id).unwrap().pop().unwrap()).unwrap();
        value["lane"]["future"] = serde_json::Value::Bool(true);
        let row: RelayCommandRow = serde_json::from_value(value).unwrap();
        put(&row);
        report(&mut inventory, "f", 13, &f);
        assert!(db.record_relay_ack(&id, &done(&f), 11).unwrap());
        assert!(db.capacity_policy().unwrap().runner("gl", 13).is_none());
        assert!(audited("lane of runner ?/13") && audited("not added: unreadable lane: "));

        // An unreadable policy is left as it is.
        db.set_raw_capacity_policy(b"not a policy");
        let g = add("g", &lane("gl", "ci"));
        report(&mut inventory, "g", 14, &g);
        assert!(db.record_relay_ack(&id, &done(&g), 12).unwrap());
        assert!(
            audited("lane of runner gl/14")
                && audited("not added: the capacity policy is unreadable")
        );
    }

    /// An update is issued once at a time, delivered until the relay settles it, its download
    /// allowed meanwhile, and audited at each step; one the relay no longer reports is failed
    /// when its next session starts.
    #[test]
    fn a_relay_update_is_issued_answered_and_settled() {
        let db = Db::open_memory().unwrap();
        let id = relay(&db);
        let sha = "cd".repeat(32);
        let command = db
            .issue_relay_command(&id, update(&sha), DAY, "alice", 10, |_| {})
            .unwrap();
        assert!(db.relay_updating_to(&id, &sha, 11).unwrap());
        assert!(!db.relay_updating_to(&id, &"ef".repeat(32), 11).unwrap());
        assert_eq!(
            db.pending_relay_commands(&id, 11).unwrap(),
            vec![command.clone()]
        );
        let err = db
            .issue_relay_command(&id, update(&sha), DAY, "alice", 12, |_| {})
            .unwrap_err();
        assert!(format!("{err:#}").contains("update in progress"), "{err:#}");

        let accepted = CommandAck {
            id: command.id.clone(),
            outcome: Outcome::Accepted,
        };
        assert!(db.record_relay_ack(&id, &accepted, 13).unwrap());
        assert!(
            !db.record_relay_ack(&id, &accepted, 14).unwrap(),
            "a duplicate"
        );
        // Accepted and reported under way: it blocks another.
        let report = Report {
            runners: vec![],
            update: Some(UpdateProgress {
                command: command.id.clone(),
                version: "0.102.0".into(),
                sha256: sha.clone(),
                phase: UpdatePhase::Draining,
                message: None,
            }),
        };
        db.record_relay(&id, RelayWrite::Report(report.clone()), 15)
            .unwrap();
        assert!(
            db.issue_relay_command(&id, update(&sha), DAY, "alice", 16, |_| {})
                .is_err()
        );
        // The session's first report names it: nothing to settle.
        let settle = |report: &Report, current| {
            db.settle_lost_relay_commands(&id, report, 18, |_| true, || current)
                .unwrap()
        };
        assert!(!settle(&report, true));
        // A superseded session's report settles nothing.
        assert!(!settle(&Report::default(), false));
        assert!(db.relay_updating_to(&id, &sha, 18).unwrap());
        // A restart lost it: it is failed, and its release no longer downloadable.
        assert!(settle(&Report::default(), true));
        let rows = db.relay_commands(&id).unwrap();
        assert!(matches!(rows[0].outcome, Some(Outcome::Failed { .. })));
        assert!(!db.relay_updating_to(&id, &sha, 19).unwrap());
        let done = CommandAck {
            id: command.id.clone(),
            outcome: Outcome::Done,
        };
        assert!(
            !db.record_relay_ack(&id, &done, 20).unwrap(),
            "after a final outcome"
        );
        let audit: Vec<String> = db
            .audit_page(Some(&id), None, 100)
            .unwrap()
            .into_iter()
            .map(|(_, a)| a.event)
            .collect();
        assert!(
            audit
                .iter()
                .any(|e| e.contains("alice issued update to vk-gitlab 0.102.0")),
            "{audit:?}"
        );
        assert!(
            audit.iter().any(|e| e.contains("no longer reports")),
            "{audit:?}"
        );

        // An unanswered command lapses at its expiry; removing the relay drops its commands.
        let lapsing = db
            .issue_relay_command(&id, update(&sha), DAY, "alice", 21, |_| {})
            .unwrap();
        assert!(db.relay_updating_to(&id, &sha, 22).unwrap());
        assert!(!db.relay_updating_to(&id, &sha, lapsing.expires_at).unwrap());
        assert!(db.remove_relay(&id, "alice", 23).unwrap());
        assert!(db.relay_commands(&id).unwrap().is_empty());
        let err = db
            .issue_relay_command(&id, update(&sha), DAY, "alice", 24, |_| {})
            .unwrap_err();
        assert!(err.is::<NotEnrolled>(), "{err:#}");
    }
}
