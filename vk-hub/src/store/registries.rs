//! Registry enrollment, pinned keys, reports, desired state and commands.
//! Separate tables and token kinds prevent confusion with nodes. Audit rows are indexed
//! by registry ID, as node audit rows are by node ID.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use redb::{Durability, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use vk_hub_proto::registry::{
    ALLOW_DELETE, ALLOW_FLAT, Command, DeleteRun, DesiredState, FlatSetting, GcPolicy, Heartbeat,
    Inventory, Operation, PrefixRetention, Report, Usage,
};
use vk_hub_proto::token::TokenKey;
use vk_hub_proto::{CommandAck, Outcome, UpdatePhase};

use super::registry_history;
use super::{
    COMMAND_KEEP, Db, NotEnrolled, TokenKind, append_audit, decode, display_safe_outcome, encode,
    outcome_text, spend_token, token_key,
};

/// Key: registry ID. Value: JSON [`RegistryRow`].
pub(super) const REGISTRIES: TableDefinition<&str, &[u8]> = TableDefinition::new("registries");

/// Key: `<registry ID>/<command ID>`. Value: JSON [`RegistryCommandRow`]. No delete: hubs
/// before deletes decode every row here to list, issue or remove a command or a release.
pub(super) const REGISTRY_COMMANDS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("registry_commands");

/// [`REGISTRY_COMMANDS`] for deletes, which those hubs never open.
pub(super) const REGISTRY_DELETES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("registry_deletes");

/// Key: [`CHOSEN`]. Value: the ID of the registry the hub keeps pipeline artifacts in
/// ([`Db::settle_artifact_registry`]).
pub(super) const ARTIFACT_REGISTRY: TableDefinition<&str, &str> =
    TableDefinition::new("artifact_registry");

const CHOSEN: &str = "chosen";

/// Every registry in `table`, by ID.
fn registry_rows(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Vec<(String, RegistryRow)>> {
    (table.iter()?)
        .map(|entry| {
            let (id, value) = entry?;
            Ok((id.value().to_string(), decode(value.value())?))
        })
        .collect()
}

/// The registry to choose for pipeline artifacts in place of `chosen`, if any: `named`, the
/// config's, once it is among `registries`; with none named and none chosen, their only
/// candidate ([`RegistryRow::artifact_candidate`]).
fn artifact_choice(
    named: Option<&str>,
    chosen: &Option<String>,
    registries: &[(String, RegistryRow)],
) -> Option<String> {
    match (named, chosen) {
        (Some(named), _) => (registries.iter().any(|(id, _)| id == named))
            .then(|| named.to_string())
            .filter(|named| Some(named) != chosen.as_ref()),
        (None, Some(_)) => None,
        (None, None) => {
            let mut candidates = (registries.iter()).filter(|(_, row)| row.artifact_candidate());
            let only = candidates.next();
            only.filter(|_| candidates.next().is_none())
                .map(|(id, _)| id.clone())
        }
    }
}

/// The table command `op` is kept in.
fn commands_table(op: &Operation) -> TableDefinition<'static, &'static str, &'static [u8]> {
    match op.delete_kind() {
        Some(_) => REGISTRY_DELETES,
        None => REGISTRY_COMMANDS,
    }
}

/// A registry as the hub knows it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRow {
    /// Its pinned ed25519 key, hex.
    pub public_key: String,
    pub hostname: String,
    pub enrolled_at: u64,
    #[serde(default)]
    pub incarnation: Option<String>,
    #[serde(default)]
    pub protocol: Option<u32>,
    #[serde(default)]
    pub last_seen: Option<u64>,
    /// When it last sent an inventory, a heartbeat or a report: unlike `last_seen`, not
    /// refreshed by a handshake alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heard_at: Option<u64>,
    #[serde(default)]
    pub inventory: Option<Inventory>,
    #[serde(default)]
    pub heartbeat: Option<Heartbeat>,
    #[serde(default)]
    pub heartbeat_at: Option<u64>,
    /// The hub's ID of the registry's latest session, and of the sessions its heartbeat, its
    /// inventory and its report came from ([`super::Sessions`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_session: Option<u64>,
    #[serde(default)]
    pub usage: Option<Usage>,
    /// Whether `usage` keeps every valid name whole, as hubs since deletes store it. Older
    /// hubs cut names to their display length unmarked, so a name in a usage they stored may
    /// be another repository's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub usage_names_whole: bool,
    #[serde(default)]
    pub report: Option<Report>,
    /// How many reports it has sent: tells a report sent after a command's acceptance from
    /// one sent before.
    #[serde(default)]
    pub reports: u64,
    /// What the hub wants of it; `None` until an operator sets anything.
    #[serde(default)]
    pub desired: Option<DesiredState>,
    /// The URL clients reach it at, `https://host[:port]` ([`normalize_registry_url`]): bound
    /// by the operator at enrollment or later, never claimed by the registry. Nodes whose
    /// `[registry]` is this URL get tokens for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The CA, PEM, its TLS certificate chains to at `url`, as the operator gave it: nodes the
    /// hub names the registry to pin it. `None`: the system's roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// The generation of the desired state each token-signing key was first sent in: the hub
    /// signs its tokens with a key only once it reports applying that generation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub key_generations: BTreeMap<String, u64>,
    /// Whether it got the default namespaces, which it does once, when it first takes tokens.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub namespaces_seeded: bool,
    /// Whether the hub has tried to give it [`super::namespaces::CI_BUILD`] by default, with
    /// the others or once on its own for a registry seeded before it was a default; set even
    /// when that namespace was skipped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub build_cache_seeded: bool,
}

impl RegistryRow {
    /// Whether it says it checks hub tokens.
    pub fn takes_tokens(&self) -> bool {
        self.inventory.as_ref().is_some_and(|i| i.tokens)
    }

    /// Whether it says it refuses the tokens of the subjects the hub revokes.
    pub fn revokes_subjects(&self) -> bool {
        self.inventory.as_ref().is_some_and(|i| i.revokes_subjects)
    }

    /// Whether the current session advertises support for job identity and directory
    /// grants in tokens. The registry may have downgraded since its last session.
    pub fn takes_job_claims(&self) -> bool {
        self.inventory_session == self.session
            && self.inventory.as_ref().is_some_and(|i| i.job_claims)
    }

    /// Whether the current session advertises support for both job identity and the pipeline
    /// source in tokens.
    pub fn takes_pipeline_sources(&self) -> bool {
        self.takes_job_claims() && self.inventory.as_ref().is_some_and(|i| i.pipeline_sources)
    }

    /// Whether the registry's current session advertises that it shares a pipeline's images and
    /// serves an artifact store.
    pub fn takes_images(&self) -> bool {
        self.takes_job_claims()
            && (self.inventory.as_ref()).is_some_and(|i| i.artifacts && i.shares_images)
    }

    /// Whether it could be the hub's artifact registry with none named: it takes tokens at a
    /// bound URL and has said it serves an artifact store. It counts from its last inventory,
    /// whichever session sent it, so one restarting is no less a candidate meanwhile.
    pub fn artifact_candidate(&self) -> bool {
        self.url.is_some()
            && self.takes_tokens()
            && self.inventory.as_ref().is_some_and(|i| i.artifacts)
    }

    /// Whether its inventory, sent in its latest session, says it serves an artifact store.
    pub fn serves_artifacts(&self) -> bool {
        self.inventory_session == self.session
            && self.inventory.as_ref().is_some_and(|i| i.artifacts)
    }

    /// The generation it last reported applying.
    pub fn applied(&self) -> u64 {
        self.report.as_ref().and_then(|r| r.applied).unwrap_or(0)
    }
}

/// Whether two bound URLs name one registry: the same host and port, whatever the scheme, so
/// `http://reg` and `https://reg:80` never go to two registries.
pub fn same_registry_url(a: &str, b: &str) -> bool {
    let authority = |u: &str| {
        let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
        let port = if scheme == "https" { "443" } else { "80" };
        // An IPv6 literal's own colons are not a port: only one after its `]` is.
        let has_port = match rest.rsplit_once(']') {
            Some((_, after)) => after.starts_with(':'),
            None => rest.contains(':'),
        };
        if has_port {
            rest.to_string()
        } else {
            format!("{rest}:{port}")
        }
    };
    authority(a) == authority(b)
}

/// `url` as the hub binds a registry's: `http` or `https`, lowercase scheme and host, no
/// default port, no path but `/`. `None` for anything else.
pub fn normalize_registry_url(url: &str) -> Option<String> {
    let normal = super::gitlabs::normalize_gitlab_url(url)?;
    let (_, rest) = normal.split_once("://")?;
    (!rest.contains('/')).then_some(normal)
}

/// How long the hub waits for a delete the registry took to end.
pub const DELETE_OUTCOME_WAIT: u64 = 86_400;

/// A command issued to a registry, and what the registry last said it came to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryCommandRow {
    pub command: Command,
    pub issued_at: u64,
    /// Issue order among the registry's commands, whatever the clock did: one more than the
    /// highest of its commands kept when this one was issued.
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    #[serde(default)]
    pub outcome_at: Option<u64>,
    /// What a delete removed, as the registry first reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<DeleteRun>,
    /// For an accepted command, how many reports its registry had sent by then
    /// ([`RegistryRow::reports`]); `None` under a hub that counted none, before the first counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_after: Option<u64>,
    /// Whether a session has taken it to send: from then on the registry may have taken it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delivered: bool,
    /// For an update, the `vk-registry` version the registry reported when it was issued
    /// ([`super::update_delivery`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_on: Option<String>,
    /// Whether its outcome is the hub's say, not the registry's: the registry's own answer,
    /// should it have taken the command after all, replaces it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_hub: bool,
}

impl RegistryCommandRow {
    /// Still to be delivered or finished.
    fn pending(&self) -> bool {
        matches!(self.outcome, None | Some(Outcome::Accepted))
    }

    /// Resending an acknowledged delete could repeat it if the registry lost its journal.
    fn redeliverable(&self) -> bool {
        self.command.op.delete_kind().is_none() || self.outcome.is_none()
    }

    /// Still to deliver or finish, and not past an expiry the registry never answered.
    fn live(&self, now: u64) -> bool {
        self.pending() && (self.outcome.is_some() || self.command.expires_at > now)
    }

    /// An update sent and not answered yet, whatever its expiry: the registry may have taken
    /// it before an abort moved its expiry, and answers it when sent again.
    fn unanswered_update(&self) -> bool {
        self.delivered
            && self.outcome.is_none()
            && matches!(self.command.op, Operation::Update { .. })
    }

    /// [`RegistryCommandRow::live`], and an update to release `sha256`.
    pub(super) fn updates_to(&self, sha256: &str, now: u64) -> bool {
        self.live(now)
            && matches!(&self.command.op, Operation::Update { sha256: s, .. } if s == sha256)
    }

    /// An unanswered update remains under way until expiry, or until answered if sent.
    /// An accepted update blocks another until a later report omits it or shows it has
    /// stopped running, including after a restart.
    pub(super) fn updating(&self, registry: &RegistryRow, now: u64) -> bool {
        if !matches!(self.command.op, Operation::Update { .. })
            || !(self.live(now) || self.unanswered_update())
        {
            return false;
        }
        match self.outcome {
            // One accepted under a hub that kept no count waits for the registry's first
            // report since.
            Some(Outcome::Accepted) => {
                self.accepted_after.unwrap_or(0) == registry.reports
                    || registry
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

    /// A delete under way for longer than [`DELETE_OUTCOME_WAIT`]: the registry may have lost
    /// it, so it is shown with its outcome unknown and ages out as if settled then. A final
    /// outcome reported later is still recorded.
    pub fn outcome_unknown(&self, now: u64) -> bool {
        self.command.op.delete_kind().is_some()
            && self.outcome == Some(Outcome::Accepted)
            && now.saturating_sub(self.outcome_at.unwrap_or(self.issued_at)) > DELETE_OUTCOME_WAIT
    }

    /// Settled more than `keep` before `now`.
    fn settled_before(&self, now: u64, keep: u64) -> bool {
        let settled_at = match &self.outcome {
            Some(Outcome::Accepted) if self.outcome_unknown(now) => {
                (self.outcome_at.unwrap_or(self.issued_at)).saturating_add(DELETE_OUTCOME_WAIT)
            }
            Some(Outcome::Accepted) => return false,
            Some(_) => self.outcome_at.unwrap_or(self.issued_at),
            None => self.command.expires_at,
        };
        now.saturating_sub(settled_at) > keep
    }
}

/// What a registry's enrollment came to.
#[derive(Debug, PartialEq, Eq)]
pub enum RegistryEnrollment {
    Enrolled {
        id: String,
    },
    /// The registry already pinned to this key, after a lost enrollment answer.
    Reenrolled {
        id: String,
    },
    /// Unknown, spent, expired, or issued for a node.
    BadToken,
}

/// A change an operator makes to a registry's desired state: `None` leaves a field alone,
/// `Some(None)` gives read-only back to the registry's own config, and schedules no gc.
#[derive(Clone, Debug, Default)]
pub struct RegistryChange {
    pub read_only: Option<Option<bool>>,
    pub gc: Option<Option<GcPolicy>>,
    pub flat: Option<FlatEdit>,
}

/// A change to the flat stores the hub binds on a registry ([`DesiredState::flat`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "edit", rename_all = "snake_case")]
pub enum FlatEdit {
    /// Bind the setting's prefix with its settings, replacing those it had.
    Set(FlatSetting),
    /// Unbind `prefix`.
    Remove { prefix: String },
}

impl RegistryRow {
    /// Whether the registry takes flat stores from the hub: it says it does, and its
    /// `[hub] allow` lists flat.
    pub fn takes_flat(&self) -> bool {
        self.inventory
            .as_ref()
            .is_some_and(|i| i.flat && i.allow.iter().any(|a| a == ALLOW_FLAT))
    }

    /// Whether the registry advertises delete support and lists `delete` in `[hub] allow`.
    pub fn takes_deletes(&self) -> bool {
        self.inventory
            .as_ref()
            .is_some_and(|i| i.deletes && i.allow.iter().any(|a| a == ALLOW_DELETE))
    }
}

/// What became of a registry's acknowledgment of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckStored {
    /// Its outcome is stored now.
    Now,
    /// Stored before, or after the command's final outcome, which it does not replace.
    Already,
    /// The hub keeps no such command: never issued, or aged out of the history.
    Unknown,
    /// Sent in a session superseded since, and not stored: the registry sends it again in its
    /// current one.
    Superseded,
}

/// What a registry's session writes.
pub enum RegistryWrite {
    Inventory(Inventory),
    Heartbeat(Heartbeat),
    Usage(Usage),
    Report(Report),
}

/// `(start, end)` of registry `id`'s commands' keys.
fn command_range(id: &str) -> (String, String) {
    (format!("{id}/"), format!("{id}0"))
}

/// Expire an unanswered registry command now. One sent already may have been taken: it is under
/// way until the registry answers it.
pub(super) fn expire_untaken(
    txn: &redb::WriteTransaction,
    key: &str,
    now: u64,
) -> Result<super::relay_commands::Expired> {
    use super::relay_commands::Expired;
    let mut table = txn.open_table(REGISTRY_COMMANDS)?;
    let Some(mut row) = table
        .get(key)?
        .map(|g| decode::<RegistryCommandRow>(g.value()))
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

/// Return live commands ([`RegistryCommandRow::live`]) and previously sent, unanswered updates in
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
        .open_table(REGISTRIES)?
        .get(id)?
        .map(|g| decode::<RegistryRow>(g.value()))
        .transpose()?
        .filter(|r| super::of_session(r.inventory_session, session))
        .and_then(|r| r.inventory)
        .map(|i| i.version);
    let (mut out, mut marked, mut refused) = (Vec::new(), false, false);
    for command in ids {
        let key = format!("{id}/{command}");
        for table in [REGISTRY_COMMANDS, REGISTRY_DELETES] {
            let mut table = txn.open_table(table)?;
            let Some(mut row) = table
                .get(key.as_str())?
                .map(|g| decode::<RegistryCommandRow>(g.value()))
                .transpose()?
            else {
                continue;
            };
            if !((row.live(now) || row.unanswered_update()) && row.redeliverable()) {
                break;
            }
            if let (Operation::Update { version, .. }, None) = (&row.command.op, &row.outcome) {
                let program = "vk-registry";
                match super::update_delivery(
                    version,
                    row.issued_on.as_deref(),
                    running.as_deref(),
                    program,
                ) {
                    super::Delivery::Send => {}
                    super::Delivery::Hold => break,
                    super::Delivery::Withhold(reason) => {
                        let outcome = display_safe_outcome(Outcome::Refused { reason });
                        let event = format!(
                            "command {} ({}): {}",
                            row.command.id,
                            operation_name(&row.command.op),
                            outcome_text(&outcome)
                        );
                        row.outcome = Some(outcome);
                        row.outcome_at = Some(now);
                        row.by_hub = true;
                        table.insert(key.as_str(), encode(&row)?.as_slice())?;
                        append_audit(txn, Some(id), "hub", &event, now)?;
                        (marked, refused) = (true, true);
                        break;
                    }
                }
            }
            if !row.delivered {
                row.delivered = true;
                table.insert(key.as_str(), encode(&row)?.as_slice())?;
                marked = true;
            }
            out.push(row.command);
            break;
        }
    }
    Ok((out, marked, refused))
}

/// [`Db::issue_registry_command`] inside `txn`.
pub(super) fn insert_registry_command(
    txn: &redb::WriteTransaction,
    id: &str,
    op: Operation,
    ttl: Duration,
    actor: &str,
    now: u64,
) -> Result<Command> {
    let Some(registry) = txn
        .open_table(REGISTRIES)?
        .get(id)?
        .map(|g| decode::<RegistryRow>(g.value()))
        .transpose()?
    else {
        return Err(NotEnrolled(id.to_string()).into());
    };
    let command = Command {
        id: crate::random_hex(vk_hub_proto::ID_BYTES)?,
        expires_at: now.saturating_add(ttl.as_secs()),
        op,
    };
    let issued_on = match &command.op {
        Operation::Update { .. } => registry.inventory.as_ref().map(|i| i.version.clone()),
        _ => None,
    };
    {
        let (start, end) = command_range(id);
        let mut seq = 0;
        let awaited = super::fleet_update::awaited(txn, id)?;
        for table in [REGISTRY_COMMANDS, REGISTRY_DELETES] {
            let mut table = txn.open_table(table)?;
            table.retain_in(start.as_str()..end.as_str(), |_, value| {
                decode::<RegistryCommandRow>(value).map_or(true, |r| {
                    awaited.contains(&r.command.id) || !r.settled_before(now, COMMAND_KEEP)
                })
            })?;
            for entry in table.range(start.as_str()..end.as_str())? {
                let row = decode::<RegistryCommandRow>(entry?.1.value())?;
                seq = seq.max(row.seq.saturating_add(1));
                if matches!(command.op, Operation::Update { .. }) && row.updating(&registry, now) {
                    bail!(
                        "registry {id} has an update in progress (command {}); wait for it \
                         to end",
                        row.command.id
                    );
                }
            }
        }
        let row = RegistryCommandRow {
            command: command.clone(),
            issued_at: now,
            seq,
            outcome: None,
            outcome_at: None,
            deleted: None,
            accepted_after: None,
            delivered: false,
            issued_on,
            by_hub: false,
        };
        let key = format!("{id}/{}", command.id);
        txn.open_table(commands_table(&command.op))?
            .insert(key.as_str(), encode(&row)?.as_slice())?;
    }
    let event = format!(
        "{actor} issued {} to registry {id} (command {})",
        operation_name(&command.op),
        command.id
    );
    append_audit(txn, Some(id), actor, &event, now)?;
    Ok(command)
}

/// A short name for an operation, for the audit log and listings.
pub fn operation_name(op: &Operation) -> String {
    match op {
        Operation::Gc { dry_run: true, .. } => "gc (dry run)".to_string(),
        Operation::Gc { .. } => "gc".to_string(),
        Operation::Update { version, .. } => format!("update to vk-registry {version}"),
        Operation::DeleteRepository { name } => format!("delete repository {name}"),
        Operation::DeleteRepositories { names } => {
            const NAMED: usize = 3;
            let mut text = format!(
                "delete {} repositor{} {}",
                names.len(),
                if names.len() == 1 { "y" } else { "ies" },
                names[..names.len().min(NAMED)].join(", ")
            );
            if names.len() > NAMED {
                text.push_str(&format!(" and {} more", names.len() - NAMED));
            }
            text
        }
        Operation::DeleteFlat { prefix } => format!("delete flat store files/{prefix}"),
    }
}

impl Db {
    /// Consume `token`, issued for a registry, and pin `public_key` (hex) as a new registry, or
    /// answer with the one it is already pinned to, audited as `actor`'s. The caller has
    /// checked the registry's signature.
    pub fn enroll_registry(
        &self,
        token: &str,
        public_key: &str,
        hostname: &str,
        actor: &str,
        now: u64,
    ) -> Result<RegistryEnrollment> {
        let key = token_key(token);
        if !self.token_live(&key, TokenKind::Registry, now)? {
            return Ok(RegistryEnrollment::BadToken);
        }
        let txn = self.db.begin_write().context("starting a write")?;
        let url = super::token_url(&txn, &key)?;
        let outcome = if spend_token(&txn, &key, TokenKind::Registry, now)? {
            let mut table = txn.open_table(REGISTRIES)?;
            let mut pinned = None;
            for entry in table.iter()? {
                let (id, value) = entry?;
                if decode::<RegistryRow>(value.value())?.public_key == public_key {
                    pinned = Some(id.value().to_string());
                    break;
                }
            }
            // A URL another registry took since the token was issued is not bound twice.
            let mut url = url;
            let mut taken = None;
            if let Some(u) = &url {
                for entry in table.iter()? {
                    let (other, value) = entry?;
                    if Some(other.value()) != pinned.as_deref()
                        && decode::<RegistryRow>(value.value())?
                            .url
                            .as_deref()
                            .is_some_and(|o| same_registry_url(o, u))
                    {
                        taken = Some((u.clone(), other.value().to_string()));
                        url = None;
                        break;
                    }
                }
            }
            let not_bound = |(u, other): &(String, String)| {
                format!("; {u} is registry {other}'s, so it is not bound")
            };
            if let Some(id) = pinned {
                let bound = match url {
                    Some(u) => {
                        let mut row = table
                            .get(id.as_str())?
                            .map(|g| decode::<RegistryRow>(g.value()))
                            .transpose()?
                            .ok_or_else(|| NotEnrolled(id.clone()))?;
                        row.url = Some(u.clone());
                        table.insert(id.as_str(), encode(&row)?.as_slice())?;
                        format!(", at {u}")
                    }
                    None => taken.as_ref().map(not_bound).unwrap_or_default(),
                };
                let event = format!("registry {id} enrolled again with its pinned key{bound}");
                append_audit(&txn, Some(&id), actor, &event, now)?;
                RegistryEnrollment::Reenrolled { id }
            } else {
                let id = crate::random_hex(vk_hub_proto::ID_BYTES)?;
                let row = RegistryRow {
                    public_key: public_key.to_string(),
                    hostname: vk_hub_proto::display_safe(hostname),
                    enrolled_at: now,
                    url,
                    ..RegistryRow::default()
                };
                table.insert(id.as_str(), encode(&row)?.as_slice())?;
                let event = match &row.url {
                    Some(u) => format!("registry {id} enrolled as {} at {u}", row.hostname),
                    None => format!("registry {id} enrolled as {}", row.hostname),
                };
                append_audit(&txn, Some(&id), actor, &event, now)?;
                RegistryEnrollment::Enrolled { id }
            }
        } else {
            RegistryEnrollment::BadToken
        };
        txn.commit().context("recording an enrollment")?;
        Ok(outcome)
    }

    pub fn registry(&self, id: &str) -> Result<Option<RegistryRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        txn.open_table(REGISTRIES)?
            .get(id)?
            .map(|g| decode(g.value()))
            .transpose()
    }

    /// Every registry, by ID.
    pub fn registries(&self) -> Result<Vec<(String, RegistryRow)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(REGISTRIES)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (id, value) = entry?;
            out.push((id.value().to_string(), decode(value.value())?));
        }
        Ok(out)
    }

    /// Remove a registry, audited as `actor`'s: its key is no longer pinned and its commands
    /// go. `Ok(false)` when there was no such registry.
    pub fn remove_registry(&self, id: &str, actor: &str, now: u64) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a write")?;
        let removed = txn.open_table(REGISTRIES)?.remove(id)?.is_some();
        if removed {
            // The artifacts went with it: the hub is free to choose again.
            let mut chosen = txn.open_table(ARTIFACT_REGISTRY)?;
            if chosen.get(CHOSEN)?.is_some_and(|c| c.value() == id) {
                chosen.remove(CHOSEN)?;
            }
            drop(chosen);
            super::namespaces::remove_namespaces_of(&txn, id)?;
            registry_history::remove_of(&txn, id)?;
            let (start, end) = command_range(id);
            for table in [REGISTRY_COMMANDS, REGISTRY_DELETES] {
                txn.open_table(table)?
                    .retain_in(start.as_str()..end.as_str(), |_, _| false)?;
            }
            append_audit(
                &txn,
                Some(id),
                actor,
                &format!("{actor} removed registry {id}"),
                now,
            )?;
        }
        txn.commit().context("removing a registry")?;
        Ok(removed)
    }

    /// The registry the hub chose to keep pipeline artifacts in, as of `txn`.
    pub(super) fn chosen_artifact_registry(txn: &redb::ReadTransaction) -> Result<Option<String>> {
        Ok(txn
            .open_table(ARTIFACT_REGISTRY)?
            .get(CHOSEN)?
            .map(|c| c.value().to_string()))
    }

    /// Settle which registry holds pipeline artifacts, and keep to it: the one
    /// `[artifacts] registry` names, once enrolled; with none named and none chosen yet, the
    /// only candidate ([`RegistryRow::artifact_candidate`]), if there is exactly one. A choice
    /// made stays until the config names another or the registry is removed: another registry
    /// coming to serve artifacts alone never takes over, since the jobs of a pipeline under
    /// way would no longer find what its earlier jobs wrote.
    pub fn settle_artifact_registry(&self, now: u64) -> Result<()> {
        let named = self.artifact_registry();
        let read = self.db.begin_read().context("starting a read")?;
        let chosen = Self::chosen_artifact_registry(&read)?;
        if artifact_choice(
            named,
            &chosen,
            &registry_rows(&read.open_table(REGISTRIES)?)?,
        )
        .is_none()
        {
            return Ok(());
        }
        drop(read);
        // Decided again in the write: what was read may have changed since.
        let txn = self.db.begin_write().context("starting a write")?;
        let chosen =
            (txn.open_table(ARTIFACT_REGISTRY)?.get(CHOSEN)?).map(|c| c.value().to_string());
        let rows = registry_rows(&txn.open_table(REGISTRIES)?)?;
        let Some(id) = artifact_choice(named, &chosen, &rows) else {
            return Ok(());
        };
        txn.open_table(ARTIFACT_REGISTRY)?
            .insert(CHOSEN, id.as_str())?;
        let how = match named {
            Some(_) => "as [artifacts] registry names it",
            None => "the only one serving them",
        };
        append_audit(
            &txn,
            Some(&id),
            "hub",
            &format!("pipeline artifacts are kept in registry {id}, {how}"),
            now,
        )?;
        txn.commit().context("choosing the artifact registry")
    }

    /// Record the hub's `session`, with its `incarnation` and protocol `version`, if `current`
    /// holds inside the write; whether it was recorded.
    pub fn record_registry_session(
        &self,
        id: &str,
        session: Option<u64>,
        incarnation: &str,
        version: u32,
        now: u64,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        self.update_registry(now, id, Durability::Immediate, |row| {
            let current = current();
            if current {
                row.session = session;
                row.incarnation = Some(incarnation.to_string());
                row.protocol = Some(version);
                row.last_seen = Some(now);
            }
            Ok((current, Vec::new()))
        })
    }

    /// Change registry `id`'s row as `change` does, as an older hub might have left it.
    #[cfg(test)]
    pub fn edit_registry(&self, id: &str, change: impl FnOnce(&mut RegistryRow)) -> Result<()> {
        self.update_registry(0, id, Durability::Immediate, |row| {
            change(row);
            Ok(((), Vec::new()))
        })
    }

    /// Change registry `id`'s update command `command` as `change` does, as an older hub might
    /// have left it.
    #[cfg(test)]
    pub fn edit_registry_command(
        &self,
        id: &str,
        command: &str,
        change: impl FnOnce(&mut RegistryCommandRow),
    ) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(REGISTRY_COMMANDS)?;
            let key = format!("{id}/{command}");
            let mut row = decode::<RegistryCommandRow>(
                table.get(key.as_str())?.context("no such command")?.value(),
            )?;
            change(&mut row);
            table.insert(key.as_str(), encode(&row)?.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Store what a registry's session reported, which the session made display-safe on
    /// receipt. A heartbeat is made durable only as a node's is (see
    /// [`Db::heartbeat_syncs`]): losing the last few in a crash costs nothing. Store counts
    /// and non-dry GC runs are committed on receipt. The row keeps the count ranked latest
    /// at receipt by [`super::registry_history::rank_ms`].
    #[cfg(test)]
    pub fn record_registry(&self, id: &str, write: RegistryWrite, now: u64) -> Result<()> {
        self.record_registry_from_session(id, write, now, None)
            .map(drop)
    }

    /// [`Db::record_registry`] of what `session` sent, stored tagged with it unless a newer
    /// session is recorded ([`super::of_session`]); whether it was stored.
    pub fn record_registry_from_session(
        &self,
        id: &str,
        write: RegistryWrite,
        now: u64,
        session: Option<u64>,
    ) -> Result<bool> {
        let deletes = match &write {
            RegistryWrite::Report(r) => Some(r.deletes.clone()),
            _ => None,
        };
        let durability = match write {
            RegistryWrite::Heartbeat(_) if !self.heartbeat_syncs(now) => Durability::None,
            _ => Durability::Immediate,
        };
        let stored = self.update_registry_in(now, id, durability, |txn, row| {
            if !super::of_session(row.session, session) {
                return Ok((false, Vec::new()));
            }
            let session = session.or(row.session);
            row.last_seen = Some(now);
            row.heard_at = Some(now);
            let mut events = Vec::new();
            match write {
                RegistryWrite::Inventory(inventory) => {
                    if let Some(old) = &row.inventory
                        && old.version != inventory.version
                    {
                        events.push((
                            "registry".to_string(),
                            format!(
                                "runs vk-registry {} (was {})",
                                inventory.version, old.version
                            ),
                        ));
                    }
                    // A registry that now reads windows in hours may hold one it read in
                    // whole days: send the same state again, under a new generation.
                    let partial_day = |d: &DesiredState| {
                        d.prefix_retention
                            .iter()
                            .flatten()
                            .any(|w| !w.retention_hours.is_multiple_of(24))
                    };
                    let applied = row.applied();
                    if inventory.hour_windows
                        && !row.inventory.as_ref().is_some_and(|i| i.hour_windows)
                        && let Some(desired) = row.desired.as_mut().filter(|d| partial_day(d))
                    {
                        desired.generation = desired.generation.max(applied).saturating_add(1);
                        events.push((
                            "hub".to_string(),
                            format!(
                                "cleanup windows sent again in hours (generation {})",
                                desired.generation
                            ),
                        ));
                    }
                    row.hostname.clone_from(&inventory.hostname);
                    row.inventory = Some(inventory);
                    row.inventory_session = session;
                }
                RegistryWrite::Heartbeat(heartbeat) => {
                    row.heartbeat = Some(heartbeat);
                    row.heartbeat_at = Some(now);
                    row.heartbeat_session = session;
                }
                RegistryWrite::Usage(usage) => {
                    registry_history::record_count(txn, id, &usage, now)?;
                    // One taken at the same time replaces it: from an older registry, the
                    // later of two counts in a second.
                    let rank = |u: &Usage| registry_history::rank_ms(u.when_ms(), now);
                    if row.usage.as_ref().is_none_or(|u| rank(u) <= rank(&usage)) {
                        row.usage = Some(usage);
                        row.usage_names_whole = true;
                    }
                }
                RegistryWrite::Report(report) => {
                    registry_history::record_report(txn, id, &report, now)?;
                    row.report = Some(report);
                    row.report_session = session;
                    row.reports = row.reports.wrapping_add(1);
                }
            }
            Ok((true, events))
        })?;
        if !stored {
            return Ok(false);
        }
        if let Some(runs) = deletes {
            self.record_registry_deletes(id, &runs)?;
        }
        Ok(true)
    }

    /// Keep what each of registry `id`'s deletes removed on its command, as first reported,
    /// so it outlasts the registry's reports. A run whose kind is not its command's is
    /// ignored.
    fn record_registry_deletes(&self, id: &str, runs: &[DeleteRun]) -> Result<()> {
        if runs.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write().context("starting a write")?;
        let mut news = false;
        {
            let mut table = txn.open_table(REGISTRY_DELETES)?;
            for run in runs {
                let key = format!("{id}/{}", run.command);
                let row = table
                    .get(key.as_str())?
                    .map(|g| decode::<RegistryCommandRow>(g.value()))
                    .transpose()?;
                if let Some(mut row) = row
                    && row.deleted.is_none()
                    && row.command.op.delete_kind() == Some(run.kind)
                {
                    row.deleted = Some(run.clone());
                    table.insert(key.as_str(), encode(&row)?.as_slice())?;
                    news = true;
                }
            }
        }
        if news {
            txn.commit().context("recording what deletes removed")?;
        } else {
            txn.abort().context("dropping a write")?;
        }
        Ok(())
    }

    /// Change registry `id`'s desired state, audited as `actor`'s; the new state, under a
    /// generation past both the hub's last and what the registry reported applying, or `None`
    /// when it was already so.
    pub fn set_registry_desired(
        &self,
        id: &str,
        change: RegistryChange,
        actor: &str,
        now: u64,
    ) -> Result<Option<DesiredState>> {
        self.update_registry(now, id, Durability::Immediate, |row| {
            let before = row.desired.clone().unwrap_or_default();
            let mut desired = before.clone();
            let mut said = Vec::new();
            if let Some(read_only) = change.read_only {
                desired.read_only = read_only;
                said.push(match read_only {
                    Some(true) => "read-only".to_string(),
                    Some(false) => "writable".to_string(),
                    None => "read-only as its config has it".to_string(),
                });
            }
            if let Some(gc) = change.gc {
                desired.gc = gc;
                said.push(match gc {
                    Some(gc) => format!(
                        "gc every {}s, retention {} days, grace {} days",
                        gc.every_secs, gc.retention_days, gc.grace_days
                    ),
                    None => "no scheduled gc".to_string(),
                });
            }
            if let Some(edit) = change.flat {
                let mut list = desired.flat.clone().unwrap_or_default();
                match edit {
                    FlatEdit::Set(s) => {
                        // Bound only by a registry that takes it, and removable whatever it
                        // takes now.
                        if !row.takes_flat() {
                            bail!(
                                "registry {id} does not take flat stores from the hub: its \
                                 inventory must advertise support and list {ALLOW_FLAT} in \
                                 [hub] allow"
                            );
                        }
                        said.push(format!("flat store {} of {} bytes", s.prefix, s.cap));
                        match list.iter_mut().find(|o| o.prefix == s.prefix) {
                            Some(o) => *o = s,
                            None => list.push(s),
                        }
                        vk_hub_proto::registry::check_flat(&list).map_err(anyhow::Error::msg)?;
                        desired.flat = Some(list);
                    }
                    FlatEdit::Remove { prefix } => {
                        let had = list.len();
                        list.retain(|o| o.prefix != prefix);
                        if list.len() != had {
                            said.push(format!("no flat store for {prefix}"));
                            desired.flat = Some(list);
                        }
                    }
                }
            }
            if desired == before {
                return Ok((None, Vec::new()));
            }
            let applied = row.report.as_ref().and_then(|r| r.applied).unwrap_or(0);
            desired.generation = before.generation.max(applied).saturating_add(1);
            row.desired = Some(desired.clone());
            let event = format!(
                "{actor} set registry {id}: {} (generation {})",
                said.join(", "),
                desired.generation
            );
            Ok((Some(desired), vec![(actor.to_string(), event)]))
        })
    }

    /// Bind registry `id` to `url` ([`normalize_registry_url`]) and the CA `ca_pem` its
    /// certificate chains to there, or unbind it (`None`, which drops the CA too), audited as
    /// `actor`'s; refused when another registry holds the URL. Whether it changed.
    pub fn set_registry_url(
        &self,
        id: &str,
        url: Option<&str>,
        ca_pem: Option<&str>,
        actor: &str,
        now: u64,
    ) -> Result<bool> {
        let url = match url {
            Some(u) => Some(
                normalize_registry_url(u)
                    .with_context(|| format!("{u:?} is not an http(s) URL with no path"))?,
            ),
            None => None,
        };
        let ca_pem = url.as_ref().and(ca_pem).map(str::to_string);
        let txn = self.db.begin_write().context("starting a write")?;
        let changed = {
            let mut table = txn.open_table(REGISTRIES)?;
            let mut row = None;
            for entry in table.iter()? {
                let (other, value) = entry?;
                let other_row = decode::<RegistryRow>(value.value())?;
                if other.value() == id {
                    row = Some(other_row);
                } else if let (Some(u), Some(o)) = (&url, &other_row.url)
                    && same_registry_url(o, u)
                {
                    bail!("{u} is registry {}'s, at {o}", other.value());
                }
            }
            let mut row = row.ok_or_else(|| NotEnrolled(id.to_string()))?;
            if (&row.url, &row.ca_pem) == (&url, &ca_pem) {
                false
            } else {
                row.url.clone_from(&url);
                row.ca_pem.clone_from(&ca_pem);
                table.insert(id, encode(&row)?.as_slice())?;
                let ca = if ca_pem.is_some() {
                    " with a CA of its own"
                } else {
                    ""
                };
                let event = match &url {
                    Some(u) => format!("{actor} bound registry {id} to {u}{ca}"),
                    None => format!("{actor} unbound registry {id} from its URL"),
                };
                append_audit(&txn, Some(id), actor, &event, now)?;
                true
            }
        };
        txn.commit().context("binding a registry's URL")?;
        Ok(changed)
    }

    /// Have registry `id`'s desired state carry the token-signing `keys`, the namespaces'
    /// `retention` and the `revoked` token subjects, recording in which generation each key was
    /// first sent. Only for a registry that takes tokens, and the subjects only for one that
    /// refuses them; the new state when it changed.
    pub fn sync_registry_tokens(
        &self,
        id: &str,
        keys: &[TokenKey],
        retention: &[PrefixRetention],
        revoked: &[String],
        now: u64,
    ) -> Result<Option<DesiredState>> {
        self.update_registry(now, id, Durability::Immediate, |row| {
            if !row.takes_tokens() {
                return Ok((None, Vec::new()));
            }
            let before = row.desired.clone().unwrap_or_default();
            let mut desired = before.clone();
            desired.token_keys = Some(keys.to_vec());
            // A registry takes windows only with gc in its `[hub] allow`; one that does not
            // keeps its own, and is not sent what it would refuse.
            desired.prefix_retention = row
                .inventory
                .as_ref()
                .is_some_and(|i| {
                    i.allow
                        .iter()
                        .any(|a| a == vk_hub_proto::registry::ALLOW_GC)
                })
                .then(|| retention.to_vec());
            // Always a list, even empty, to a registry that takes one: none would keep the
            // subjects it was sent before.
            desired.revoked_subjects = row.revokes_subjects().then(|| revoked.to_vec());
            if desired == before {
                return Ok((None, Vec::new()));
            }
            desired.generation = before.generation.max(row.applied()).saturating_add(1);
            row.key_generations
                .retain(|kid, _| keys.iter().any(|k| &k.kid == kid));
            for k in keys {
                row.key_generations
                    .entry(k.kid.clone())
                    .or_insert(desired.generation);
            }
            row.desired = Some(desired.clone());
            let kids: Vec<&str> = keys.iter().map(|k| k.kid.as_str()).collect();
            let revoked = match &desired.revoked_subjects {
                Some(r) => format!(", {} revoked subject(s)", r.len()),
                None => String::new(),
            };
            let event = format!(
                "token keys {} and {} retention window(s){revoked} sent (generation {})",
                kids.join(", "),
                retention.len(),
                desired.generation
            );
            Ok((Some(desired), vec![("hub".to_string(), event)]))
        })
    }

    /// Issue `op` to registry `id`, valid for `ttl`, audited as `actor`'s. Settled commands
    /// older than a month go in the same write.
    pub fn issue_registry_command(
        &self,
        id: &str,
        op: Operation,
        ttl: Duration,
        actor: &str,
        now: u64,
    ) -> Result<Command> {
        let txn = self.db.begin_write().context("starting a write")?;
        if matches!(op, Operation::Update { .. }) {
            super::fleet_update::refuse_held(&txn)?;
        }
        let command = insert_registry_command(&txn, id, op, ttl, actor, now)?;
        txn.commit().context("issuing a command")?;
        Ok(command)
    }

    /// Live commands in issue order, and updates sent and unanswered, excluding deletes the
    /// registry has acknowledged.
    pub fn pending_registry_commands(&self, id: &str, now: u64) -> Result<Vec<Command>> {
        Ok(self
            .registry_commands(id)?
            .into_iter()
            .filter(|r| (r.live(now) || r.unanswered_update()) && r.redeliverable())
            .map(|r| r.command)
            .collect())
    }

    /// [`Db::take_registry_session_commands`] for no session the hub numbered.
    #[cfg(test)]
    pub fn take_registry_commands(
        &self,
        id: &str,
        ids: &[String],
        now: u64,
    ) -> Result<Vec<Command>> {
        Ok(self.take_registry_session_commands(id, None, ids, now)?.0)
    }

    /// [`take_to_send`] in a write of its own: the commands to send, and whether any was
    /// refused.
    pub fn take_registry_session_commands(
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

    /// Every command kept for registry `id`, oldest first.
    pub fn registry_commands(&self, id: &str) -> Result<Vec<RegistryCommandRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let (start, end) = command_range(id);
        let mut rows = Vec::new();
        for table in [REGISTRY_COMMANDS, REGISTRY_DELETES] {
            let table = txn.open_table(table)?;
            for entry in table.range(start.as_str()..end.as_str())? {
                rows.push(decode::<RegistryCommandRow>(entry?.1.value())?);
            }
        }
        rows.sort_by_key(|r| (r.seq, r.issued_at));
        Ok(rows)
    }

    /// [`Db::record_registry_session_ack`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_registry_ack(&self, id: &str, ack: &CommandAck, now: u64) -> Result<AckStored> {
        self.record_registry_session_ack(id, None, ack, now)
    }

    /// Store and audit registry `id`'s outcome for command `ack.id`, sent in `session`, unless
    /// a newer session is recorded ([`super::of_session`]).
    pub fn record_registry_session_ack(
        &self,
        id: &str,
        session: Option<u64>,
        ack: &CommandAck,
        now: u64,
    ) -> Result<AckStored> {
        let key = format!("{id}/{}", ack.id);
        let outcome = display_safe_outcome(ack.outcome.clone());
        let txn = self.db.begin_write().context("starting a write")?;
        let registry = txn
            .open_table(REGISTRIES)?
            .get(id)?
            .map(|g| decode::<RegistryRow>(g.value()))
            .transpose()?;
        if !super::of_session(registry.as_ref().and_then(|r| r.session), session) {
            txn.abort().context("dropping a write")?;
            return Ok(AckStored::Superseded);
        }
        let reports = registry.map(|r| r.reports);
        let (mut news, mut known) = (None, false);
        for table in [REGISTRY_COMMANDS, REGISTRY_DELETES] {
            let mut table = txn.open_table(table)?;
            let row = table
                .get(key.as_str())?
                .map(|g| decode::<RegistryCommandRow>(g.value()))
                .transpose()?;
            news = match row {
                // A final outcome stays, unless the hub's.
                Some(mut row)
                    if (row.pending() || row.by_hub) && row.outcome.as_ref() != Some(&outcome) =>
                {
                    row.outcome = Some(outcome.clone());
                    row.outcome_at = Some(now);
                    row.by_hub = false;
                    if outcome == Outcome::Accepted {
                        row.accepted_after = reports;
                    }
                    table.insert(key.as_str(), encode(&row)?.as_slice())?;
                    Some(row.command)
                }
                Some(_) => None,
                None => continue,
            };
            known = true;
            break;
        }
        let Some(command) = news else {
            txn.abort().context("dropping a write")?;
            return Ok(match known {
                true => AckStored::Already,
                false => AckStored::Unknown,
            });
        };
        let event = format!(
            "command {} ({}): {}",
            command.id,
            operation_name(&command.op),
            outcome_text(&outcome)
        );
        append_audit(&txn, Some(id), "registry", &event, now)?;
        txn.commit().context("recording an ack")?;
        Ok(AckStored::Now)
    }

    /// Settle as failed registry `id`'s accepted updates that `report`, the first of a
    /// session, does not name: the registry lost track of them, so no final ack will come, and
    /// left live they would go again every session and keep their release on the hub. Only a
    /// session's first report tells: a later one can be sent between an update's acceptance
    /// and its start. Require `current` inside the write to reject superseded sessions'
    /// reports. Return whether any update was settled.
    pub fn settle_unreported_updates(
        &self,
        id: &str,
        report: &Report,
        now: u64,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let named = report.update.as_ref().map(|u| u.command.as_str());
        let outcome = Outcome::Failed {
            message: "the registry no longer reports this update".to_string(),
        };
        let txn = self.db.begin_write().context("starting a write")?;
        if !current() {
            txn.abort().context("dropping a write")?;
            return Ok(false);
        }
        let mut settled = Vec::new();
        {
            let mut table = txn.open_table(REGISTRY_COMMANDS)?;
            let (start, end) = command_range(id);
            for entry in table.range(start.as_str()..end.as_str())? {
                let (key, value) = entry?;
                let row = decode::<RegistryCommandRow>(value.value())?;
                if row.outcome == Some(Outcome::Accepted)
                    && matches!(row.command.op, Operation::Update { .. })
                    && named != Some(row.command.id.as_str())
                {
                    settled.push((key.value().to_string(), row));
                }
            }
            for (key, row) in &mut settled {
                row.outcome = Some(outcome.clone());
                row.outcome_at = Some(now);
                table.insert(key.as_str(), encode(row)?.as_slice())?;
            }
        }
        if settled.is_empty() {
            txn.abort().context("dropping a write")?;
            return Ok(false);
        }
        for (_, row) in &settled {
            let event = format!(
                "command {} ({}): {}",
                row.command.id,
                operation_name(&row.command.op),
                outcome_text(&outcome)
            );
            append_audit(&txn, Some(id), "hub", &event, now)?;
        }
        txn.commit().context("settling lost updates")?;
        Ok(true)
    }

    /// Whether registry `id` has a live update to release `sha256`: what its download is
    /// allowed for.
    pub fn registry_updating_to(&self, id: &str, sha256: &str, now: u64) -> Result<bool> {
        Ok(self
            .registry_commands(id)?
            .iter()
            .any(|r| r.updates_to(sha256, now)))
    }

    /// Read-modify-write registry `id`'s row and append the audit pairs `change` returns, in
    /// one transaction at `durability`. [`NotEnrolled`] when the registry was removed.
    fn update_registry<R>(
        &self,
        now: u64,
        id: &str,
        durability: Durability,
        change: impl FnOnce(&mut RegistryRow) -> Result<(R, Vec<(String, String)>)>,
    ) -> Result<R> {
        self.update_registry_in(now, id, durability, |_, row| change(row))
    }

    /// Like [`Db::update_registry`], but passes the transaction to `change`.
    fn update_registry_in<R>(
        &self,
        now: u64,
        id: &str,
        durability: Durability,
        change: impl FnOnce(&WriteTransaction, &mut RegistryRow) -> Result<(R, Vec<(String, String)>)>,
    ) -> Result<R> {
        let mut txn = self.db.begin_write().context("starting a write")?;
        let out = {
            let mut table = txn.open_table(REGISTRIES)?;
            let mut row = match table.get(id)? {
                Some(g) => decode::<RegistryRow>(g.value())?,
                None => return Err(NotEnrolled(id.to_string()).into()),
            };
            let (out, events) = change(&txn, &mut row)?;
            table.insert(id, encode(&row)?.as_slice())?;
            for (actor, event) in events {
                append_audit(&txn, Some(id), &actor, &event, now)?;
            }
            out
        };
        txn.set_durability(durability)
            .context("setting a write's durability")?;
        txn.commit().context("updating a registry")?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vk_hub_proto::registry::DeleteKind;

    /// A command row as 0.121.0, the last hub without deletes, decodes one.
    mod v0_121 {
        use serde::Deserialize;

        #[derive(Debug, Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        #[allow(dead_code)]
        pub enum Operation {
            Gc {
                retention_days: u64,
                grace_days: u64,
                #[serde(default)]
                dry_run: bool,
            },
            Update {
                version: String,
                sha256: String,
                size: u64,
                #[serde(default)]
                signature: Option<String>,
            },
        }

        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        pub struct Command {
            pub id: String,
            pub expires_at: u64,
            pub op: Operation,
        }

        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        pub struct RegistryCommandRow {
            pub command: Command,
            pub issued_at: u64,
            #[serde(default)]
            pub seq: u64,
            #[serde(default)]
            pub outcome: Option<vk_hub_proto::Outcome>,
            #[serde(default)]
            pub outcome_at: Option<u64>,
        }
    }

    /// Deletes are kept where a hub without them never reads, so rolled back to one it lists,
    /// issues and removes commands as before; listed here, they come in issue order with the
    /// others. What a delete removed stays with it once reported, unless reported for
    /// another kind of delete.
    #[test]
    fn deletes_are_kept_apart_and_keep_what_they_removed() {
        let dir = std::env::temp_dir().join(format!("vk-hub-reg-deletes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("hub.redb")).unwrap();
        let ttl = Duration::from_secs(600);
        let (token, _) = db
            .create_token_for(TokenKind::Registry, ttl, None, "t", 1)
            .unwrap();
        let RegistryEnrollment::Enrolled { id } =
            db.enroll_registry(&token, "aa", "reg", "p", 1).unwrap()
        else {
            panic!("not enrolled");
        };
        let gc = Operation::Gc {
            retention_days: 7,
            grace_days: 1,
            dry_run: false,
        };
        let repository = Operation::DeleteRepository { name: "a/b".into() };
        let first = db
            .issue_registry_command(&id, gc.clone(), ttl, "t", 2)
            .unwrap();
        let delete = db
            .issue_registry_command(&id, repository, ttl, "t", 3)
            .unwrap();
        let last = db.issue_registry_command(&id, gc, ttl, "t", 4).unwrap();
        let many = Operation::DeleteRepositories {
            names: vec!["a/c".into(), "a/d".into()],
        };
        let many = db.issue_registry_command(&id, many, ttl, "t", 5).unwrap();

        let ids: Vec<String> = db
            .registry_commands(&id)
            .unwrap()
            .into_iter()
            .map(|r| r.command.id)
            .collect();
        assert_eq!(
            ids,
            [
                first.id.clone(),
                delete.id.clone(),
                last.id.clone(),
                many.id.clone()
            ]
        );
        {
            let txn = db.db.begin_read().unwrap();
            let table = txn.open_table(REGISTRY_COMMANDS).unwrap();
            let mut old = 0;
            for entry in table.iter().unwrap() {
                serde_json::from_slice::<v0_121::RegistryCommandRow>(entry.unwrap().1.value())
                    .unwrap();
                old += 1;
            }
            assert_eq!(old, 2);
        }

        let run = |kind, removed| DeleteRun {
            command: delete.id.clone(),
            at: 5,
            kind,
            removed,
            ..DeleteRun::default()
        };
        let report = |deletes| {
            RegistryWrite::Report(Report {
                deletes,
                ..Report::default()
            })
        };
        let deleted = || {
            db.registry_commands(&id)
                .unwrap()
                .into_iter()
                .find(|r| r.command.id == delete.id)
                .unwrap()
                .deleted
        };
        db.record_registry(&id, report(vec![run(DeleteKind::Flat, 9)]), 5)
            .unwrap();
        assert_eq!(
            deleted(),
            None,
            "a flat store's count went on a repository's delete"
        );
        db.record_registry(&id, report(vec![run(DeleteKind::Repository, 2)]), 6)
            .unwrap();
        db.record_registry(&id, report(vec![run(DeleteKind::Repository, 3)]), 7)
            .unwrap();
        db.record_registry(&id, report(vec![]), 8).unwrap();
        assert_eq!(deleted(), Some(run(DeleteKind::Repository, 2)));
        // A delete the registry took is not delivered again; other commands are.
        let pending = |now| -> Vec<String> {
            db.pending_registry_commands(&id, now)
                .unwrap()
                .into_iter()
                .map(|c| c.id)
                .collect()
        };
        assert!(pending(8).contains(&delete.id));
        for c in [&first, &delete] {
            let accepted = CommandAck {
                id: c.id.clone(),
                outcome: Outcome::Accepted,
            };
            assert_eq!(
                db.record_registry_ack(&id, &accepted, 8).unwrap(),
                AckStored::Now
            );
        }
        let ids = pending(8);
        assert!(ids.contains(&first.id) && ids.contains(&many.id), "{ids:?}");
        assert!(!ids.contains(&delete.id), "{ids:?}");
        let ack = CommandAck {
            id: delete.id.clone(),
            outcome: Outcome::Done,
        };
        let stored = |now| db.record_registry_ack(&id, &ack, now).unwrap();
        assert_eq!(stored(9), AckStored::Now);
        assert_eq!(stored(9), AckStored::Already);

        assert!(db.remove_registry(&id, "t", 10).unwrap());
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(REGISTRY_DELETES).unwrap();
        assert!(table.iter().unwrap().next().is_none());
        drop(table);
        drop(txn);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A delete the registry took but never reported ending has its outcome unknown after a
    /// while, takes a late outcome still, and ages out like a settled command.
    #[test]
    fn a_delete_never_reported_ending_ages_out() {
        let dir = std::env::temp_dir().join(format!("vk-hub-reg-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("hub.redb")).unwrap();
        let ttl = Duration::from_secs(600);
        let (token, _) = db
            .create_token_for(TokenKind::Registry, ttl, None, "t", 1)
            .unwrap();
        let RegistryEnrollment::Enrolled { id } =
            db.enroll_registry(&token, "aa", "reg", "p", 1).unwrap()
        else {
            panic!("not enrolled");
        };
        let issue = |now| {
            let op = Operation::DeleteRepository { name: "a/b".into() };
            db.issue_registry_command(&id, op, ttl, "t", now).unwrap()
        };
        let ack = |c: &Command, outcome, now| {
            let ack = CommandAck {
                id: c.id.clone(),
                outcome,
            };
            db.record_registry_ack(&id, &ack, now).unwrap()
        };
        let row = |c: &Command| {
            db.registry_commands(&id)
                .unwrap()
                .into_iter()
                .find(|r| r.command.id == c.id)
        };
        let late = issue(2);
        let lost = issue(2);
        assert_eq!(ack(&late, Outcome::Accepted, 3), AckStored::Now);
        assert_eq!(ack(&lost, Outcome::Accepted, 3), AckStored::Now);
        let wait = 3 + DELETE_OUTCOME_WAIT;
        assert!(!row(&lost).unwrap().outcome_unknown(wait));
        assert!(row(&lost).unwrap().outcome_unknown(wait + 1));
        assert_eq!(ack(&late, Outcome::Done, wait + 2), AckStored::Now);
        assert_eq!(row(&late).unwrap().outcome, Some(Outcome::Done));

        issue(wait + COMMAND_KEEP);
        assert!(row(&lost).is_some(), "gone before its keep");
        issue(wait + COMMAND_KEEP + 1);
        assert!(row(&lost).is_none(), "an unknown outcome kept forever");
        // An outcome arriving after that is not stored, and says so.
        let at = wait + COMMAND_KEEP + 2;
        assert_eq!(ack(&lost, Outcome::Done, at), AckStored::Unknown);
        assert!(row(&lost).is_none());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// One host and port is one registry whatever the scheme, an IPv6 literal's included.
    #[test]
    fn a_registry_url_names_a_host_and_port() {
        assert!(same_registry_url("http://reg", "https://reg:80"));
        assert!(!same_registry_url("http://reg", "https://reg"));
        assert!(same_registry_url("http://[::1]", "https://[::1]:80"));
        assert!(!same_registry_url("http://[::1]", "https://[::1]"));
        assert!(!same_registry_url("http://[::1]:8080", "http://[::1]"));
    }
}
