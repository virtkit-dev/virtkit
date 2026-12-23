//! The hub's database: enrolled nodes, what the hub wants of them and the commands issued to
//! them, the releases it holds and its rollouts of them, outstanding enrollment tokens, the
//! web UI's sign-in links and sessions, the roles granted to people who sign in through OIDC,
//! and the audit log, in [`redb`] like `vk-registry`'s
//! accounts store — tables of JSON rows, small enough that listing every node is a scan.
//!
//! Enrollment tokens, sign-in tokens and session secrets are stored as `sha256` hashes, so
//! the file cannot enroll a node or supply sign-in credentials. A read transaction rejects
//! token guesses without a durable write. Spending a token shares one write transaction with
//! what it opens — the node's pinned key, the session — so concurrent requests can enroll
//! only one node or open only one session per token.
//!
//! Every string a node or the host's `vk` reports is stored through
//! [`vk_hub_proto::display_safe`]: the database is where it crosses into the operator's
//! terminal and pages.
//!
//! Heartbeats are written at [`Durability::None`]: one arrives from every node every few
//! seconds, and losing the last few to a crash costs nothing — the next one replaces them.
//! One a minute is durable all the same ([`HEARTBEAT_SYNC_SECS`]). A node's workloads are
//! written at [`Durability::None`] too, since the node sends them again on every session;
//! they change with every CI job started or ended, so they are kept apart from the node's
//! row, which every heartbeat rewrites, and their memory readings apart from them.
//! Everything else is durable.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vk_hub_proto::egress::NodeEgressCaps;
use vk_hub_proto::{
    Acquisition, Command, CommandAck, DesiredState, Heartbeat, Inventory, NodeState, Operation,
    Outcome, Report, STEERING, SettingsReport, Workload,
};

use crate::rollout::{
    DeleteRule, Effect, Facts, NodeStatus, RolloutAction, RolloutRow, RolloutState,
};

mod admissions;
mod approvals;
mod audit;
mod clients;
mod deploy;
mod dir_subjects;
mod egress;
mod egress_rules;
mod fleet_update;
mod gitlabs;
mod jobs;
mod keys;
mod media;
mod namespaces;
mod observed;
mod packed;
mod policy;
mod registries;
mod registry_history;
mod relay_commands;
mod relays;
mod settings;
mod target;
mod token_keys;
mod tools;

pub use admissions::StoredAdmission;
pub use approvals::{
    Decision, Gate, GateJob, ProjectRef, ProjectRow, ProjectState, ProjectView, Refusal,
    RejectedGitlab,
};
pub use audit::{AUDIT_SCAN, AuditCategory, AuditFilter, AuditFound, who as audit_who};
pub use clients::{CLIENT_ACTIVE_SECS, ClientRow, MAX_INSTANCES_PER_KEY};
pub use dir_subjects::{
    MAX_SUBJECT_BYTES, SubjectRow, SubjectsChanged, check_stored_subject, valid_subject_name,
};
pub use egress::{AllowRequest, AllowSaved, BlockedRow, MAX_MUTE_REASON, Mute, RowRange, Stored};
pub use egress_rules::{
    DEFAULT_RULE, EgressRuleRow, RuleChange, RuleMode, RulesChanged, phase_text as rule_phase_text,
    resolve_egress,
};
pub use fleet_update::{actor as fleet_update_actor, drives, relay_unhealthy};
pub use gitlabs::{
    GitlabRefused, GitlabRow, normalize_gitlab_url, valid_gitlab_name, valid_project_path,
};
pub use jobs::{
    DEFAULT_JOB_HISTORY, EgressRulesApplied, JobFilter, JobOutcome, JobPage, JobRow,
    MAX_JOB_HISTORY, NoAccess, PREPARE_STAGE, RegistryAccess, RequestRow, SchedulingIdentity,
    Submitted,
};
pub use keys::{
    ANY_POOL, ApiPrincipal, KeyOp, KeyPolicy, KeyRefused, KeyRow, KeysChanged, MAX_KEY_TTL,
    MAX_NAME, PrincipalKind, Scope, envelope_text, valid_name,
};
pub use media::{
    Added as MediumAdded, ApprovalsFull, LicenseKind, Location, MAX_SOURCES, MAX_TEXT, MAX_URL,
    Medium, MediumEdit, MediumInfo, MediumKind, MediumRow, Stale, days_of,
};
#[cfg(test)]
pub(crate) use media::{MAX_LINE, MAX_LOCATIONS, MAX_MEDIA};
pub use namespaces::{
    CI_BUILD, CI_CACHE, CI_PIPELINE, Expect, NamespaceChanged, NamespaceRow, Nodes, NsGrant,
    PLACEHOLDERS, filled_by, parse_grants, prefix_retention, resolve, resolve_guest, resolve_node,
    retention_in, retention_text, static_prefix,
};
pub use observed::{
    Coverages, MAX_OBSERVED_CONTACTS, ObservedFilter, ObservedSubject, ObservedUse, UNREPORTED,
};
pub use policy::{ConversionNote, PolicyRefused, policy_changes};
pub use registries::{
    AckStored, FlatEdit, RegistryChange, RegistryCommandRow, RegistryEnrollment, RegistryRow,
    RegistryWrite, normalize_registry_url, operation_name as registry_operation_name,
};
pub use registry_history::{DayBefore, StoreCount, rank as report_rank};
pub use relay_commands::{RelayCommandRow, relay_operation_name};
pub use relays::{PendingGitlab, RelayEnrollment, RelayRow, RelayWrite};
pub use settings::{
    Layer as SettingsLayer, Layers as SettingsLayers, keys as setting_keys, registry_table,
    shown as setting_shown,
};
pub use token_keys::{TokenKeyRow, signing_key};
pub use tools::{Tools, ToolsRow};

/// Key: node ID. Value: JSON [`NodeRow`].
const NODES: TableDefinition<&str, &[u8]> = TableDefinition::new("nodes");
/// Key: `sha256(token)`, hex. Value: JSON [`TokenRow`].
const TOKENS: TableDefinition<&str, &[u8]> = TableDefinition::new("tokens");
/// Key: `<node id>/<command id>`, so a node's commands are one range. Value: JSON
/// [`CommandRow`].
const COMMANDS: TableDefinition<&str, &[u8]> = TableDefinition::new("commands");
/// Key: a sequence number, oldest first. Value: JSON [`AuditRow`].
const AUDIT: TableDefinition<u64, &[u8]> = TableDefinition::new("audit");
/// Key: `(node id, sequence number)` of each node's audit rows, so one node's log is a range.
const AUDIT_BY_NODE: TableDefinition<(&str, u64), ()> = TableDefinition::new("audit_by_node");
/// Key: `sha256(sign-in token)`, hex. Value: JSON [`LoginRow`].
const UI_LOGINS: TableDefinition<&str, &[u8]> = TableDefinition::new("ui_logins");
/// Key: `sha256(session secret)`, hex. Value: JSON [`UiSessionRow`].
const UI_SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("ui_sessions");
/// Each node's latest [`Workloads`], by node ID: the list, without its memory readings.
const WORKLOADS: TableDefinition<&str, &[u8]> = TableDefinition::new("workloads");
/// What each node's workloads hold, by node ID: a map of workload ID to bytes.
const WORKLOAD_MEM: TableDefinition<&str, &[u8]> = TableDefinition::new("workload_mem");
/// Key: a `vk` release's sha256, hex. Value: JSON [`ReleaseRow`]; the binary is the file of
/// that name in the hub's releases directory.
const RELEASES: TableDefinition<&str, &[u8]> = TableDefinition::new("releases");
/// Key: rollout ID. Value: JSON [`RolloutRow`].
const ROLLOUTS: TableDefinition<&str, &[u8]> = TableDefinition::new("rollouts");
/// Key: an email address, lowercase, or [`ANYONE`]. Value: JSON [`AccountRow`]: the role
/// `vk-hub accounts grant` gave whoever the OIDC provider signs in with it.
const ACCOUNTS: TableDefinition<&str, &[u8]> = TableDefinition::new("accounts");

/// The most audit rows kept. Bounded by count rather than age: a quiet fleet keeps its history
/// for years, and a busy one keeps the newest hundred thousand actions and outcomes — months
/// at the rate of a few dozen nodes. Past it, the oldest go, a thousand at a time.
const AUDIT_MAX: u64 = 100_000;
const AUDIT_PRUNE: u64 = 1000;

/// How long a command is kept once it is settled — finished, refused, expired, or never
/// taken by its expiry — for `vk-hub nodes` and a look back. The audit log keeps the record.
pub(super) const COMMAND_KEEP: u64 = 30 * 86_400;

/// At least this often, in seconds, a heartbeat's write is made durable. redb keeps every
/// non-durable commit's bookkeeping in memory, and the pages it frees unreusable, until the
/// next durable one; a fleet whose inventories stay put commits nothing else.
const HEARTBEAT_SYNC_SECS: u64 = 60;

/// The most filesystems, memory nodes, hardware checks and runner names kept from one
/// inventory: far above what a host reports, and a bound on the row a node can make the hub
/// store and every listing read back.
const MAX_INVENTORY_ITEMS: usize = 64;

/// Every enrollment token starts with this, so one pasted into the wrong place is
/// recognizable.
const TOKEN_PREFIX: &str = "vkh_";

/// The longest-lived token an operator may issue. A token is a bearer credential for adding
/// a machine to the fleet; one that outlives its purpose by months is one somebody finds.
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(30 * 86_400);

/// Every web UI sign-in token starts with this.
pub(crate) const LOGIN_PREFIX: &str = "vkl_";

/// The longest-lived sign-in link: it is meant to be opened right away, by whoever asked
/// for it.
pub const MAX_LOGIN_TTL: Duration = Duration::from_secs(86_400);

/// How long a web UI session lasts from sign-in: a working day, then a new link.
pub const UI_SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

/// How many live web UI sessions one identity may hold through OIDC: a sign-in past that ends
/// its oldest, so that sign-ins the `*` grant admits at will do not grow the table without
/// bound.
pub const MAX_OIDC_SESSIONS: usize = 8;

/// How many hex digits of a session's key name it: in `vk-hub ui sessions` and `vk-hub local
/// sessions`, and in the audit log as the principal of what it did. 48 bits, unique among the
/// few sessions a hub holds but not guaranteed to be: `logout <id>` ends every session that
/// shares one, and a browser's own sign-out ends its session by the whole key.
const SESSION_ID_LEN: usize = 12;

/// What a web UI session may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read everything.
    Viewer,
    /// And act: in local mode, stop, start, reboot and remove VMs.
    Operator,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LoginRow {
    role: Role,
    issued_by: String,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct UiSessionRow {
    role: Role,
    issued_by: String,
    created_at: u64,
    expires_at: u64,
    /// Who signed in, for a session opened through OIDC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
}

/// The grant that admits anyone the OIDC provider signs in, verified email or not, whom no
/// grant of their own names: only ever as a viewer.
pub const ANYONE: &str = "*";

/// `e` as the hub keeps an email address it gives a role to: lowercased, as addresses are
/// compared ignoring ASCII case — full Unicode folding would let a different address
/// (`\u{212a}` for `k`) match. `None` for what is not an address: no `@`, or whitespace,
/// control or invisible characters, which no identity the provider signs in can carry.
pub fn normalize_email(e: &str) -> Option<String> {
    let bad = |c: char| c.is_whitespace() || c.is_control() || vk_hub_proto::invisible(c);
    (e.contains('@') && !e.chars().any(bad)).then(|| e.to_ascii_lowercase())
}

/// What a grant is keyed by: an address, normalized, or [`ANYONE`].
pub fn account_key(e: &str) -> Option<String> {
    if e == ANYONE {
        return Some(ANYONE.to_string());
    }
    normalize_email(e)
}

/// The role `grants` give a sign-in as `identity` — its verified email, normalized, if it has
/// one: its own grant, else [`ANYONE`]'s, else `default_role`.
fn granted_role(
    grants: &BTreeMap<String, Role>,
    identity: Option<&str>,
    default_role: Option<Role>,
) -> Option<Role> {
    identity
        .and_then(|who| grants.get(who))
        .or_else(|| grants.get(ANYONE))
        .copied()
        .or(default_role)
}

/// The role a sign-in through OIDC gets by the grants in `table`, with `email` as the
/// verified address the provider signed someone in with if any: the address's grant, else
/// [`ANYONE`]'s, else `default_role`, and whether it is not the address's own. What is not
/// an address, as [`normalize_email`] takes them, is no email.
fn oidc_role_in(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    email: Option<&str>,
    default_role: Option<Role>,
) -> Result<Option<(Role, bool)>> {
    let email = email.and_then(normalize_email);
    let mut grants = BTreeMap::new();
    for key in email.iter().map(String::as_str).chain([ANYONE]) {
        if let Some(row) = table.get(key)? {
            grants.insert(key.to_string(), decode::<AccountRow>(row.value())?.role);
        }
    }
    let own = email.as_ref().is_some_and(|e| grants.contains_key(e));
    Ok(granted_role(&grants, email.as_deref(), default_role).map(|role| (role, !own)))
}

/// A role granted to an email address, for sign-in through OIDC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRow {
    pub role: Role,
    /// Who granted it: `uid <n>` over the admin socket, or a web UI session's principal.
    pub granted_by: String,
    pub granted_at: u64,
}

/// The result of granting or revoking a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountChange {
    /// The role granted before; `None` where there was no grant.
    pub previous: Option<Role>,
    /// How many of the address's web UI sessions it ended.
    pub ended: usize,
}

/// A web UI session, as the UI and `vk-hub ui sessions` see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSession {
    /// The start of its key, the hash of its secret — [`SESSION_ID_LEN`] hex digits, which
    /// another session may share: what names it, and no use as the secret.
    pub id: String,
    pub role: Role,
    /// Who issued the sign-in link it was opened with, or the OIDC issuer it was opened
    /// through.
    pub issued_by: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// Who signed in, for a session opened through OIDC: their email, or `sub <subject>`.
    #[serde(default)]
    pub identity: Option<String>,
}

impl UiSession {
    fn new(key: &str, row: UiSessionRow) -> Self {
        UiSession {
            id: key.get(..SESSION_ID_LEN).unwrap_or(key).to_string(),
            role: row.role,
            issued_by: row.issued_by,
            created_at: row.created_at,
            expires_at: row.expires_at,
            identity: row.identity,
        }
    }

    /// Who the audit log says did what this session did.
    pub fn principal(&self) -> String {
        match &self.identity {
            Some(who) => format!("ui session {} ({}, {who})", self.id, self.role.name()),
            None => format!("ui session {} ({})", self.id, self.role.name()),
        }
    }
}

/// The most pools a node is in: every page and placement reads them with its row, so they
/// are bounded.
pub const MAX_NODE_POOLS: usize = 256;

/// An enrolled node. Fields added later carry `#[serde(default)]` so rows written by an
/// older hub still read.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeRow {
    /// The pinned ed25519 public key, hex.
    pub public_key: String,
    /// The hostname given at enrollment, replaced by each inventory's.
    pub hostname: String,
    pub enrolled_at: u64,
    /// The incarnation of the node's latest session.
    #[serde(default)]
    pub incarnation: Option<String>,
    /// The protocol version of the node's latest session.
    #[serde(default)]
    pub protocol: Option<u32>,
    /// When the node last authenticated or sent anything.
    #[serde(default)]
    pub last_seen: Option<u64>,
    /// When it last sent an inventory, a heartbeat or a report: unlike `last_seen`, not
    /// refreshed by a handshake alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heard_at: Option<u64>,
    /// The hub's ID of the node's latest session, and of the sessions its inventory and its
    /// report came from: either from an earlier session predates what the node runs now
    /// ([`Sessions`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_session: Option<u64>,
    /// The IP address the node's latest session came from, as the hub saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(default)]
    pub inventory: Option<Inventory>,
    #[serde(default)]
    pub heartbeat: Option<Heartbeat>,
    #[serde(default)]
    pub heartbeat_at: Option<u64>,
    /// How many VMs the node last said it runs, listed or not; `None` until it has said.
    #[serde(default)]
    pub workloads: Option<u32>,
    /// The node's latest report of itself, without its workloads: those are kept apart.
    #[serde(default)]
    pub report: Option<Report>,
    /// What the hub wants of the node; `None` until an operator sets it or the hub adopts the
    /// node's reported applied state.
    #[serde(default)]
    pub desired: Option<DesiredState>,
    /// Fields of `desired` set by an operator on the defaults before the node's state was
    /// known. Unset fields come from the node's applied state when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_on_defaults: Option<SetFields>,
    /// The pools the operator put the node in, which placed jobs name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<String>,
}

/// Which fields of a desired state an operator set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetFields {
    pub ceiling: bool,
    pub acquisition: bool,
}

/// One change an operator makes to what the hub wants of a node.
#[derive(Clone, Copy, Debug)]
pub enum DesiredChange {
    Ceiling(Option<u32>),
    Acquisition(Acquisition),
}

/// A command issued to a node, and what the node last said it came to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandRow {
    pub command: Command,
    pub issued_at: u64,
    /// Issue order among the node's commands, whatever the clock did: one more than the
    /// highest of its commands kept when this one was issued.
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    #[serde(default)]
    pub outcome_at: Option<u64>,
    /// For an update, the `vk` version the node reported when it was issued: it is delivered
    /// only to a session that reports that version still, or one older than the update's
    /// ([`Db::deliverable_commands`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_on: Option<String>,
    /// Whether its outcome is the hub's say, not the node's: the node's own answer, should it
    /// have taken the command after all, replaces it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_hub: bool,
}

impl CommandRow {
    /// Still to be delivered or finished: no outcome yet, or one that is under way.
    fn pending(&self) -> bool {
        matches!(self.outcome, None | Some(Outcome::Accepted))
    }

    /// Still to deliver or finish, and not past an expiry the node never answered: it would
    /// only refuse it. A command the node has accepted runs on past its expiry.
    fn live(&self, now: u64) -> bool {
        self.pending() && (self.outcome.is_some() || self.command.expires_at > now)
    }

    /// [`CommandRow::live`], and an update to release `sha256`: what keeps the release on the
    /// hub, and what a node's download of it is allowed for.
    fn updates_to(&self, sha256: &str, now: u64) -> bool {
        self.live(now)
            && matches!(&self.command.op, Operation::Update { sha256: s, .. } if s == sha256)
    }

    /// Settled more than `keep` before `now`: a final outcome that old, or an expiry that
    /// old for a command never taken.
    fn settled_before(&self, now: u64, keep: u64) -> bool {
        let settled_at = match &self.outcome {
            Some(Outcome::Accepted) => return false,
            Some(_) => self.outcome_at.unwrap_or(self.issued_at),
            None => self.command.expires_at,
        };
        now.saturating_sub(settled_at) > keep
    }
}

/// Identify the live session for update verification. Each peer row records the session in
/// the write that admits it. Inventory and reports carry that session ID, as do relay and
/// registry heartbeats. Evidence counts only when its tag and the row match the live session.
pub trait Sessions {
    /// Whether peer `id` is in session and heard from lately.
    fn connected(&self, id: &str) -> bool;
    /// Whether peer `id` is connected in `recorded`, the session its row records.
    fn current(&self, id: &str, recorded: Option<u64>) -> bool;
}

/// Sessions the hub did not number, as tests write them: a peer `self` calls connected is
/// current in whichever session its row records.
impl<F: Fn(&str) -> bool> Sessions for F {
    fn connected(&self, id: &str) -> bool {
        self(id)
    }

    fn current(&self, id: &str, _: Option<u64>) -> bool {
        self(id)
    }
}

/// What becomes of an unanswered update to `version` of `program`, issued over `issued_on`
/// (`None`: unknown, from an older hub or before the peer reported one), for a session that reports running `running`
/// (`None`: not yet).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    Send,
    /// Kept until the session says what its peer runs.
    Hold,
    /// Withheld: the peer runs another version than the one the update was issued over, or,
    /// that one unknown, a version not shown to precede the target.
    Withhold(String),
}

/// See [`Delivery`]. Nodes, relays and registries all go by it.
pub(crate) fn update_delivery(
    version: &str,
    issued_on: Option<&str>,
    running: Option<&str>,
    program: &str,
) -> Delivery {
    let Some(running) = running else {
        return Delivery::Hold;
    };
    let behind = crate::target::order(running, version) == Some(std::cmp::Ordering::Less);
    match issued_on {
        _ if behind => Delivery::Send,
        Some(issued_on) if running == issued_on => Delivery::Send,
        Some(issued_on) => Delivery::Withhold(format!(
            "not delivered: it runs {program} {running} now, not the {program} {issued_on} it \
             was issued over"
        )),
        None => Delivery::Withhold(format!(
            "not delivered: it runs {program} {running} now, not a version before {version}"
        )),
    }
}

/// Numbered writes must match the row's recorded session. Tests may write without a session.
pub(crate) fn of_session(recorded: Option<u64>, session: Option<u64>) -> bool {
    session.is_none_or(|s| recorded == Some(s))
}

/// Whether evidence tagged with each of `tags` is that of peer `id`'s live session, the one
/// its row records as `recorded`.
pub(crate) fn of_live_session(
    sessions: &dyn Sessions,
    id: &str,
    recorded: Option<u64>,
    tags: &[Option<u64>],
) -> bool {
    sessions.current(id, recorded) && tags.iter().all(|t| *t == recorded)
}

/// Whether node `row`'s inventory and, unless it is monitored only, its report are of its live
/// session.
pub(crate) fn node_current(sessions: &dyn Sessions, id: &str, row: &NodeRow) -> bool {
    let monitored_only = row.protocol.is_some_and(|v| v < STEERING);
    let report = if monitored_only {
        row.session
    } else {
        row.report_session
    };
    of_live_session(sessions, id, row.session, &[row.inventory_session, report])
}

/// What a node last said runs on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workloads {
    pub listed: Vec<Workload>,
    /// Running, but left out of `listed` by the node or cut by the hub.
    #[serde(default)]
    pub omitted: u32,
    /// What each listed one holds on the host, in bytes, by its ID, from the latest heartbeat.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mem_bytes: BTreeMap<String, u64>,
}

/// A binary the hub holds for its nodes, registries or relays to update to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRow {
    /// The version the operator stated, which the binary's `--version` must report.
    pub version: String,
    pub size: u64,
    /// A release key's ed25519 signature, base64: over [`vk_hub_proto::release_message`] for
    /// `vk`, over [`vk_hub_proto::registry::release_message`] for [`REGISTRY_PROGRAM`], over
    /// [`vk_hub_proto::gitlab::release_message`] for `vk-gitlab`.
    #[serde(default)]
    pub signature: Option<String>,
    /// The program it is: `vk` for nodes when absent, else [`Program::name`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub added_at: u64,
    pub added_by: String,
}

/// The program of a `vk-registry` release.
pub const REGISTRY_PROGRAM: &str = "vk-registry";

/// A program the hub holds releases of, and what runs it. Its name is what `--program` takes
/// and what a release's row stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Program {
    /// `vk`, which nodes run.
    #[serde(rename = "vk")]
    Vk,
    /// `vk-registry`, which registries run.
    #[serde(rename = "vk-registry")]
    Registry,
    /// `vk-gitlab`, which GitLab relays run.
    #[serde(rename = "vk-gitlab")]
    Gitlab,
    /// `vk-hub`, which the hub updates itself to.
    #[serde(rename = "vk-hub")]
    Hub,
}

impl Program {
    pub const ALL: [Program; 4] = [
        Program::Vk,
        Program::Registry,
        Program::Gitlab,
        Program::Hub,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Program::Vk => "vk",
            Program::Registry => REGISTRY_PROGRAM,
            Program::Gitlab => "vk-gitlab",
            Program::Hub => "vk-hub",
        }
    }

    pub fn parse(name: &str) -> Option<Program> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    /// What runs it: `nodes`, `registries`, `relays` or `this hub`.
    pub fn runners(self) -> &'static str {
        match self {
            Program::Vk => "nodes",
            Program::Registry => "registries",
            Program::Gitlab => "relays",
            Program::Hub => "this hub",
        }
    }

    /// An install command and description for messages about this program's release `short`.
    pub fn next_step(self, short: &str) -> String {
        match self {
            Program::Vk => format!("`vk-hub rollout create --release {short}` rolls it out"),
            Program::Registry => {
                format!("`vk-hub registries update <id> --release {short}` updates one to it")
            }
            Program::Gitlab => {
                format!("`vk-hub relays update <id> --release {short}` updates one to it")
            }
            Program::Hub => format!("`vk-hub update --release {short}` updates this hub to it"),
        }
    }

    /// The names of every program, for a message: `vk, vk-registry, vk-gitlab or vk-hub`.
    pub fn names() -> String {
        let names: Vec<&str> = Self::ALL.iter().map(|p| p.name()).collect();
        match names.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
            _ => names.join(""),
        }
    }

    /// The [`ReleaseRow::program`] value: absent for `vk`, as in rows predating other programs.
    pub fn stored(self) -> Option<String> {
        (self != Program::Vk).then(|| self.name().to_string())
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ReleaseRow {
    /// The program it is: `vk`, [`REGISTRY_PROGRAM`], `vk-gitlab` or `vk-hub`.
    pub fn program(&self) -> &str {
        self.program.as_deref().unwrap_or("vk")
    }

    pub fn is(&self, program: Program) -> bool {
        self.program() == program.name()
    }
}

/// A release as `vk-hub release list` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub sha256: String,
    #[serde(flatten)]
    pub row: ReleaseRow,
}

/// One line of the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRow {
    pub at: u64,
    /// The node it is about; `None` for the hub's own, and for everything in local mode.
    #[serde(default)]
    pub node: Option<String>,
    /// Who: `uid <n>` for an operator on the admin socket, a session's principal for what it
    /// did, `vk-hub local` for what local mode did as it started, `peer <addr>` for an
    /// enrollment, and whom an OIDC provider signed in for a sign-in the hub refused.
    pub actor: String,
    pub event: String,
}

#[derive(Serialize, Deserialize)]
struct TokenRow {
    created_at: u64,
    expires_at: u64,
    /// What it enrolls; tokens from before registries enroll nodes.
    #[serde(default)]
    kind: TokenKind,
    /// The bound URL of the registry enrolled with this token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}

/// What an enrollment token enrolls: a node, a registry or a GitLab relay, never another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    #[default]
    Node,
    Registry,
    Gitlab,
}

impl TokenKind {
    pub fn name(self) -> &'static str {
        match self {
            TokenKind::Node => "node",
            TokenKind::Registry => "registry",
            TokenKind::Gitlab => "gitlab",
        }
    }
}

/// A pool validation error reported to the caller.
#[derive(Debug)]
pub struct PoolsRefused(pub String);

impl std::fmt::Display for PoolsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PoolsRefused {}

/// A node's row is gone: it was never enrolled, or has been removed.
#[derive(Debug)]
pub struct NotEnrolled(pub String);

impl std::fmt::Display for NotEnrolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "node {} is not enrolled", self.0)
    }
}

impl std::error::Error for NotEnrolled {}

/// A rollout asked to pause, resume or abort from a state that does not allow it.
#[derive(Debug)]
pub struct RolloutConflict {
    pub id: String,
    pub state: &'static str,
    pub action: RolloutAction,
}

impl std::fmt::Display for RolloutConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rollout {} is {}; it cannot be {}",
            crate::rollout::short_id(&self.id),
            self.state,
            self.action.done()
        )
    }
}

impl std::error::Error for RolloutConflict {}

/// A deletion refused by [`RolloutRow::undeletable`] under the requested rule.
#[derive(Debug)]
pub struct RolloutUndeletable {
    pub id: String,
    pub state: &'static str,
    pub why: &'static str,
}

impl RolloutUndeletable {
    /// What keeps rollout `id` under `rule`, if anything does.
    pub fn of(id: &str, row: &RolloutRow, rule: DeleteRule) -> Option<Self> {
        Some(RolloutUndeletable {
            id: id.to_string(),
            state: row.state.name(),
            why: row.undeletable(rule)?,
        })
    }
}

impl std::fmt::Display for RolloutUndeletable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rollout {} is {}; {}",
            crate::rollout::short_id(&self.id),
            self.state,
            self.why
        )
    }
}

impl std::error::Error for RolloutUndeletable {}

/// The node's latest session ran a protocol version below [`STEERING`]: the hub can monitor
/// it, not steer it.
#[derive(Debug)]
pub struct MonitoringOnly {
    pub id: String,
    pub version: u32,
}

impl std::fmt::Display for MonitoringOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "node {} speaks fleet protocol version {}: the hub can monitor it but not steer \
             it; update its vk",
            self.id, self.version
        )
    }
}

impl std::error::Error for MonitoringOnly {}

/// A grant change refused: it would take the operator role from the last address granted it.
#[derive(Debug)]
pub struct LastOperator;

impl std::fmt::Display for LastOperator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("it would leave no address granted the operator role")
    }
}

impl std::error::Error for LastOperator {}

/// The node's latest session ran a protocol version below [`vk_hub_proto::TOOLS`]: it cannot
/// take a tools build.
#[derive(Debug)]
pub struct ToolsUnsupported {
    pub id: String,
    pub version: u32,
}

impl std::fmt::Display for ToolsUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "node {} last connected at protocol version {}, and tools take version {}: update \
             its vk",
            self.id,
            self.version,
            vk_hub_proto::TOOLS
        )
    }
}

impl std::error::Error for ToolsUnsupported {}

/// Refuse to steer node `id` whose latest session ran below [`STEERING`]. A node that has not
/// connected yet is taken at its word: what it is sent waits for a session that can carry it.
pub(crate) fn steerable(id: &str, row: &NodeRow) -> Result<()> {
    match row.protocol {
        Some(version) if version < STEERING => Err(MonitoringOnly {
            id: id.to_string(),
            version,
        }
        .into()),
        _ => Ok(()),
    }
}

/// What an enrollment came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrollment {
    Enrolled {
        node_id: String,
    },
    /// Return the node already pinned to this key. After a lost enrollment reply, a node
    /// retries with a new token and the same key, meeting the original enrollment requirements.
    Reenrolled {
        node_id: String,
    },
    /// The token is unknown, already used, or expired — deliberately not said which, to a
    /// caller who may be guessing.
    BadToken,
}

/// The database, whose writes [`Db::seal`] holds while the hub hands over to a release.
struct Store {
    db: Database,
    /// Whether writes wait for [`Db::unseal`]; held while one begins, so none begins once
    /// sealed.
    sealed: std::sync::Mutex<bool>,
    unsealed: std::sync::Condvar,
}

impl Store {
    fn new(db: Database) -> Self {
        Store {
            db,
            sealed: std::sync::Mutex::new(false),
            unsealed: std::sync::Condvar::new(),
        }
    }

    /// Begin a write once the database is unsealed. Every hub write must use this method,
    /// not [`Database::begin_write`]. While sealed, it blocks the calling thread, including
    /// runtime workers, until exec or unsealing from a blocking thread. That thread does not
    /// depend on these blocked writes.
    fn begin_write(&self) -> Result<redb::WriteTransaction, redb::TransactionError> {
        let mut sealed = self
            .sealed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *sealed {
            sealed = self
                .unsealed
                .wait(sealed)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        // Begun with the lock held: a seal waits for this write to have begun, then for it to
        // end.
        self.db.begin_write()
    }
}

/// For reads: a write through [`Database::begin_write`] would not wait for the seal.
impl std::ops::Deref for Store {
    type Target = Database;

    fn deref(&self) -> &Database {
        &self.db
    }
}

pub struct Db {
    db: Store,
    /// `[jobs] egress_rules`: placed jobs, and gitlab-runner's under the Fallback, get the
    /// hub's egress layer.
    egress_rules: bool,
    /// `[jobs] require_job_build_cache`: placed jobs go only to nodes announcing
    /// `job_build_cache`.
    require_job_build_cache: bool,
    /// `[[subject]]`: the directory grants of placed jobs.
    dir_subjects: std::sync::Arc<Vec<crate::dirs::DirSubject>>,
    /// `[artifacts] registry`: the ID of the hub's artifact registry, when the config names one.
    artifact_registry: Option<String>,
    /// When a heartbeat's write was last made durable ([`HEARTBEAT_SYNC_SECS`]).
    heartbeat_synced_at: AtomicU64,
    /// When requests past their keep were last swept.
    requests_swept_at: AtomicU64,
    /// `[oidc] default_role`, used when no grant matches an OIDC sign-in.
    oidc_default_role: Option<Role>,
    /// The job specs' dictionaries, prepared ([`packed`]).
    spec_dicts: std::sync::Mutex<packed::SpecDicts>,
    /// What a page of the job history reads of each job ([`jobs::Briefs`]).
    job_briefs: std::sync::RwLock<jobs::BriefState>,
}

/// Open the database file at `path`, creating it — and a `0700` directory for it — if absent;
/// `what` names it in a warning.
///
/// The file is created `0600` and only ever opened `O_NOFOLLOW`, as the registry's accounts db
/// is: the hub database holds who may sign in.
pub(crate) fn open_file(path: &Path, what: &str) -> Result<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        crate::warn_if_mode(
            parent,
            0o022,
            "the hub's data directory",
            "it is writable by others, who could replace the database in it",
        );
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    // `create_new` first: creation is when the mode is honoured and a planted symlink
    // refused outright.
    match opts.clone().create_new(true).open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = opts.open(path).with_context(|| {
                format!(
                    "opening {} (a symlink at this path is refused)",
                    path.display()
                )
            })?;
            crate::warn_if_file_mode(
                &file,
                path,
                0o077,
                what,
                "it is group/world-accessible — restrict it to 0600",
            );
            Ok(file)
        }
        Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
    }
}

impl Db {
    /// Open the database at `path`, creating it — and a `0700` directory for it — if absent
    /// ([`open_file`]).
    pub fn open(path: &Path) -> Result<Self> {
        let file = open_file(path, "hub database")?;
        let db = Database::builder()
            .create_with_backend(redb::backends::FileBackend::new(file))
            .with_context(|| {
                format!(
                    "opening the hub database at {}: only one vk-hub may hold it",
                    path.display()
                )
            })?;
        Self::init(db)
    }

    #[cfg(test)]
    pub fn open_memory() -> Result<Self> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .context("opening an in-memory hub database")?;
        Self::init(db)
    }

    /// The hub with `[jobs] egress_rules = true` when `on`.
    pub fn with_egress_rules(mut self, on: bool) -> Self {
        self.egress_rules = on;
        self
    }

    /// The hub with `[jobs] require_job_build_cache = true` when `on`.
    pub fn with_require_job_build_cache(mut self, on: bool) -> Self {
        self.require_job_build_cache = on;
        self
    }

    /// Install previously validated directory subjects.
    pub fn with_dir_subjects(mut self, subjects: Vec<crate::dirs::DirSubject>) -> Self {
        self.dir_subjects = std::sync::Arc::new(subjects);
        self
    }

    /// Name the hub's artifact registry, as the config does.
    pub fn with_artifact_registry(mut self, id: Option<String>) -> Self {
        self.artifact_registry = id;
        self
    }

    /// `[artifacts] registry`: the ID of the hub's artifact registry, when the config names one.
    pub fn artifact_registry(&self) -> Option<&str> {
        self.artifact_registry.as_deref()
    }

    /// `[[subject]]`: the directory grants of placed jobs.
    pub fn dir_subjects(&self) -> std::sync::Arc<Vec<crate::dirs::DirSubject>> {
        self.dir_subjects.clone()
    }

    /// Whether `[jobs] require_job_build_cache` is set: placed jobs go only to nodes caching
    /// their builds by the job's scope ([`vk_hub_proto::Inventory::job_build_cache`]).
    pub fn job_build_cache_required(&self) -> bool {
        self.require_job_build_cache
    }

    /// Whether `[jobs] egress_rules` is set: placed jobs get the hub's egress layer, and are
    /// placed only on nodes that enforce it.
    pub fn egress_rules_on(&self) -> bool {
        self.egress_rules
    }

    /// Use `role` for OIDC sessions when no grant matches.
    pub fn with_oidc_default_role(mut self, role: Role) -> Self {
        self.oidc_default_role = Some(role);
        self
    }

    /// The OIDC role used when no grant matches.
    pub fn oidc_default_role(&self) -> Option<Role> {
        self.oidc_default_role
    }

    /// Block new writes, wait for the active write, then commit with [`Durability::Immediate`]
    /// and quick repair. This makes earlier [`Durability::None`] writes durable and records
    /// allocator state before exec. The release opens the file after this process's descriptors
    /// and lock close, without a [`Database`] drop or a potentially slow repair on a large
    /// database. Writes wait until [`Db::unseal`]; a failed seal is undone.
    pub fn seal(&self) -> Result<()> {
        *self
            .db
            .sealed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        let sealed = (|| -> Result<()> {
            let mut txn = self
                .db
                .db
                .begin_write()
                .context("starting the last write")?;
            txn.set_durability(Durability::Immediate)
                .context("making the last write durable")?;
            txn.set_quick_repair(true);
            txn.commit().context("committing the last write")
        })();
        if sealed.is_err() {
            self.unseal();
        }
        sealed
    }

    /// Let writes begin again, after a [`Db::seal`] whose release was not executed.
    pub fn unseal(&self) {
        *self
            .db
            .sealed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        self.db.unsealed.notify_all();
    }

    fn init(db: Database) -> Result<Self> {
        let txn = db
            .begin_write()
            .context("starting the hub db's first write")?;
        txn.open_table(NODES).context("opening the nodes table")?;
        txn.open_table(policy::CAPACITY_POLICY)
            .context("opening the capacity policy table")?;
        txn.open_table(admissions::ADMISSIONS)
            .context("opening the admissions table")?;
        txn.open_table(TOKENS).context("opening the tokens table")?;
        txn.open_table(registries::REGISTRIES)
            .context("opening the registries table")?;
        txn.open_table(registries::REGISTRY_COMMANDS)
            .context("opening the registry commands table")?;
        txn.open_table(registries::ARTIFACT_REGISTRY)
            .context("opening the artifact registry table")?;
        let backfill = registry_history::missing(&txn).context("listing the tables")?;
        txn.open_table(registry_history::REGISTRY_COUNTS)
            .context("opening the registry counts table")?;
        txn.open_table(registry_history::REGISTRY_GC_RUNS)
            .context("opening the registry gc runs table")?;
        txn.open_table(registries::REGISTRY_DELETES)
            .context("opening the registry deletes table")?;
        txn.open_table(COMMANDS)
            .context("opening the commands table")?;
        txn.open_table(AUDIT).context("opening the audit table")?;
        txn.open_table(AUDIT_BY_NODE)
            .context("opening the audit index")?;
        txn.open_table(audit::AUDIT_BY_WHO)
            .context("opening the audit index by who")?;
        txn.open_table(UI_LOGINS)
            .context("opening the sign-in links table")?;
        txn.open_table(UI_SESSIONS)
            .context("opening the web UI sessions table")?;
        txn.open_table(WORKLOADS)
            .context("opening the workloads table")?;
        txn.open_table(WORKLOAD_MEM)
            .context("opening the workload memory table")?;
        txn.open_table(RELEASES)
            .context("opening the releases table")?;
        txn.open_table(ROLLOUTS)
            .context("opening the rollouts table")?;
        txn.open_table(target::TARGET)
            .context("opening the target table")?;
        txn.open_table(settings::SETTINGS)
            .context("opening the settings table")?;
        txn.open_table(ACCOUNTS)
            .context("opening the accounts table")?;
        txn.open_table(keys::API_KEYS)
            .context("opening the API keys table")?;
        txn.open_table(clients::CLIENTS)
            .context("opening the client instances table")?;
        txn.open_table(jobs::JOBS)
            .context("opening the jobs table")?;
        txn.open_table(jobs::JOB_BY_ADMISSION)
            .context("opening the jobs-by-admission table")?;
        txn.open_table(tools::TOOLS)
            .context("opening the tools table")?;
        txn.open_table(media::MEDIA)
            .context("opening the media table")?;
        txn.open_table(deploy::DEPLOY)
            .context("opening the tools builds table")?;
        txn.open_table(jobs::JOB_SPECS)
            .context("opening the job specs table")?;
        txn.open_table(jobs::REQUESTS)
            .context("opening the requests table")?;
        txn.open_table(jobs::JOB_TAILS)
            .context("opening the job output tails table")?;
        txn.open_table(jobs::LEGACY_TAILS)
            .context("opening the unpacked job output tails table")?;
        txn.open_table(packed::SPEC_DICTS)
            .context("opening the job spec dictionaries table")?;
        txn.open_table(jobs::JOB_CACHE)
            .context("opening the job output cache table")?;
        txn.open_table(jobs::JOB_TAIL_LENS)
            .context("opening the job output lengths table")?;
        txn.open_table(gitlabs::GITLABS)
            .context("opening the GitLab instances table")?;
        txn.open_table(relays::RELAYS)
            .context("opening the relays table")?;
        txn.open_table(relay_commands::RELAY_COMMANDS)
            .context("opening the relay commands table")?;
        txn.open_table(fleet_update::FLEET_UPDATES)
            .context("opening the fleet updates table")?;
        txn.open_table(approvals::GITLAB_PROJECTS)
            .context("opening the GitLab projects table")?;
        txn.open_table(approvals::REJECTED_GITLABS)
            .context("opening the rejected GitLab servers table")?;
        txn.open_table(namespaces::NAMESPACES)
            .context("opening the namespaces table")?;
        txn.open_table(token_keys::TOKEN_KEYS)
            .context("opening the token keys table")?;
        txn.open_table(token_keys::REVOKED_SUBJECTS)
            .context("opening the revoked token subjects table")?;
        txn.open_table(egress_rules::EGRESS_RULES)
            .context("opening the egress rules table")?;
        txn.open_table(egress_rules::EGRESS_RULES_META)
            .context("opening the egress rules' generation")?;
        txn.open_table(dir_subjects::DIR_SUBJECTS)
            .context("opening the subjects table")?;
        txn.open_table(dir_subjects::DIR_SUBJECTS_META)
            .context("opening the subjects' generation")?;
        jobs::order_jobs(&txn).context("ordering the job history")?;
        jobs::index_job_cache(&txn).context("indexing the job output cache")?;
        jobs::count_jobs(&txn).context("counting the job history by key")?;
        audit::index_audit_by_who(&txn).context("indexing the audit log by who")?;
        gitlabs::assign_ids(&txn).context("giving GitLab instances enrollment IDs")?;
        approvals::migrate_bound_keys(&txn, crate::now_secs())
            .context("converting the API keys bound to GitLab instances")?;
        egress::share_history(&txn).context("gathering the history's egress reports")?;
        registry_history::record_rows(&txn, backfill, crate::now_secs())
            .context("recording the registries' latest counts and gc runs")?;
        policy::drop_headroom_labels(&txn, crate::now_secs())
            .context("dropping node labels from the capacity policy's headroom")?;
        policy::convert_stored(&txn, crate::now_secs())
            .context("converting the capacity policy to lanes")?;
        policy::select_reported_pools(&txn, crate::now_secs())
            .context("having the capacity policy's lanes select pools")?;
        txn.commit().context("initializing the hub database")?;
        let spec_dicts = packed::SpecDicts::load(&db).context("loading the job spec dictionary")?;
        let db = Db {
            spec_dicts: std::sync::Mutex::new(spec_dicts),
            job_briefs: std::sync::RwLock::default(),
            db: Store::new(db),
            egress_rules: false,
            require_job_build_cache: false,
            dir_subjects: std::sync::Arc::default(),
            artifact_registry: None,
            heartbeat_synced_at: AtomicU64::new(0),
            requests_swept_at: AtomicU64::new(0),
            oidc_default_role: None,
        };
        // A test reads the history's pages as soon as it opens the database; the hub reads
        // them in the background ([`crate::jobs::drive`]).
        #[cfg(test)]
        db.read_job_briefs()?;
        Ok(db)
    }

    /// [`Db::create_token_for`] a node.
    #[cfg(test)]
    pub fn create_token(&self, ttl: Duration, actor: &str, now: u64) -> Result<(String, u64)> {
        self.create_token_for(TokenKind::Node, ttl, None, actor, now)
    }

    /// Issue a single-use token enrolling `kind`, valid for `ttl`, audited as `actor`'s; a
    /// registry's may bind it to `url`. Returns the token — shown once, never stored — and
    /// when it expires. Expired tokens are swept in the same write.
    pub fn create_token_for(
        &self,
        kind: TokenKind,
        ttl: Duration,
        url: Option<&str>,
        actor: &str,
        now: u64,
    ) -> Result<(String, u64)> {
        if ttl.is_zero() || ttl > MAX_TOKEN_TTL {
            bail!(
                "a token's lifetime must be between 1s and {} days",
                MAX_TOKEN_TTL.as_secs() / 86_400
            );
        }
        let url = match url {
            None => None,
            Some(_) if kind != TokenKind::Registry => bail!("only a registry is bound to a URL"),
            Some(u) => {
                let normal = registries::normalize_registry_url(u)
                    .with_context(|| format!("{u:?} is not an http(s) URL with no path"))?;
                if let Some((id, _)) = self.registries()?.into_iter().find(|(_, r)| {
                    r.url
                        .as_deref()
                        .is_some_and(|u| registries::same_registry_url(u, &normal))
                }) {
                    bail!("{normal} is registry {id}'s");
                }
                Some(normal)
            }
        };
        let token = format!("{TOKEN_PREFIX}{}", crate::random_hex(32)?);
        let expires_at = now.saturating_add(ttl.as_secs());
        let txn = self.db.begin_write().context("starting a write")?;
        {
            let mut table = txn.open_table(TOKENS)?;
            let mut expired = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                if decode::<TokenRow>(value.value())?.expires_at <= now {
                    expired.push(key.value().to_string());
                }
            }
            for key in expired {
                table.remove(key.as_str())?;
            }
            let row = TokenRow {
                created_at: now,
                expires_at,
                kind,
                url: url.clone(),
            };
            table.insert(token_key(&token).as_str(), encode(&row)?.as_slice())?;
        }
        let event = match kind {
            TokenKind::Node => format!(
                "{actor} issued an enrollment token valid for {}s",
                ttl.as_secs()
            ),
            kind => format!(
                "{actor} issued a {} enrollment token valid for {}s",
                kind.name(),
                ttl.as_secs()
            ),
        };
        append_audit(&txn, None, actor, &event, now)?;
        txn.commit().context("storing an enrollment token")?;
        Ok((token, expires_at))
    }

    /// Consume `token` and pin `public_key` (hex) as a new node, or answer with the node it is
    /// already pinned to, audited as `actor`'s. The caller has checked the node's signature.
    pub fn enroll(
        &self,
        token: &str,
        public_key: &str,
        hostname: &str,
        actor: &str,
        now: u64,
    ) -> Result<Enrollment> {
        let key = token_key(token);
        if !self.token_live(&key, TokenKind::Node, now)? {
            return Ok(Enrollment::BadToken);
        }
        let txn = self.db.begin_write().context("starting a write")?;
        let outcome = if spend_token(&txn, &key, TokenKind::Node, now)? {
            let mut nodes = txn.open_table(NODES)?;
            let mut pinned = None;
            for entry in nodes.iter()? {
                let (id, value) = entry?;
                if decode::<NodeRow>(value.value())?.public_key == public_key {
                    pinned = Some(id.value().to_string());
                    break;
                }
            }
            if let Some(node_id) = pinned {
                let event = format!("node {node_id} enrolled again with its pinned key");
                append_audit(&txn, Some(&node_id), actor, &event, now)?;
                Enrollment::Reenrolled { node_id }
            } else {
                let node_id = crate::random_hex(vk_hub_proto::ID_BYTES)?;
                let row = NodeRow {
                    public_key: public_key.to_string(),
                    hostname: vk_hub_proto::display_safe(hostname),
                    enrolled_at: now,
                    ..NodeRow::default()
                };
                nodes.insert(node_id.as_str(), encode(&row)?.as_slice())?;
                let event = format!("node {node_id} enrolled as {}", row.hostname);
                append_audit(&txn, Some(&node_id), actor, &event, now)?;
                Enrollment::Enrolled { node_id }
            }
        } else {
            Enrollment::BadToken
        };
        txn.commit().context("recording an enrollment")?;
        Ok(outcome)
    }

    /// Whether the token hashed to `key` is live and issued for `kind`, checked in a read so
    /// that a bad token costs no write. Expired tokens are left for `create_token`'s sweep:
    /// removing one here would be the write this read exists to avoid.
    fn token_live(&self, key: &str, kind: TokenKind, now: u64) -> Result<bool> {
        let txn = self.db.begin_read().context("starting a read")?;
        Ok(txn
            .open_table(TOKENS)?
            .get(key)?
            .map(|g| decode::<TokenRow>(g.value()))
            .transpose()?
            .is_some_and(|row| row.expires_at > now && row.kind == kind))
    }

    pub fn node(&self, id: &str) -> Result<Option<NodeRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(NODES)?;
        table
            .get(id)?
            .map(|g| decode::<NodeRow>(g.value()))
            .transpose()
    }

    /// Read node `id` and its workloads in one snapshot, with [`Db::workloads`] semantics.
    /// Return `None` if the node does not exist.
    pub fn node_with_workloads(&self, id: &str) -> Result<Option<(NodeRow, Option<Workloads>)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let Some(row) = txn
            .open_table(NODES)?
            .get(id)?
            .map(|g| decode::<NodeRow>(g.value()))
            .transpose()?
        else {
            return Ok(None);
        };
        Ok(Some((row, workloads_in(&txn, id)?)))
    }

    /// Every node's hostname, by ID.
    pub fn node_names(&self) -> Result<Vec<(String, String)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        Ok(nodes_in(&txn)?
            .into_iter()
            .map(|(id, row)| (id, row.hostname))
            .collect())
    }

    /// Every node, by ID.
    pub fn nodes(&self) -> Result<Vec<(String, NodeRow)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        nodes_in(&txn)
    }

    /// Change node `id`'s row as `change` does, as an earlier session might have left it.
    #[cfg(test)]
    pub fn edit_node(&self, id: &str, change: impl FnOnce(&mut NodeRow)) -> Result<()> {
        self.update_txn(0, id, |row, _| {
            change(row);
            Ok(((), Vec::new(), Durability::Immediate))
        })
    }

    /// [`Db::record_node_session`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_session(
        &self,
        id: &str,
        incarnation: &str,
        version: u32,
        address: Option<IpAddr>,
        now: u64,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        self.record_node_session(id, None, incarnation, version, address, now, current)
    }

    /// Record the hub's `session`, with its `incarnation`, protocol `version` and peer
    /// `address`, only if `current` holds inside the write, preserving a newer session's values
    /// if superseded. Return whether the session was recorded.
    #[allow(clippy::too_many_arguments)]
    pub fn record_node_session(
        &self,
        id: &str,
        session: Option<u64>,
        incarnation: &str,
        version: u32,
        address: Option<IpAddr>,
        now: u64,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        self.update_txn(now, id, |row, _| {
            let current = current();
            if current {
                row.session = session;
                row.incarnation = Some(incarnation.to_string());
                row.protocol = Some(version);
                row.address = address;
                row.last_seen = Some(now);
            }
            Ok((current, Vec::new(), Durability::Immediate))
        })
    }

    /// Remove a node, audited as `actor`'s: its key is no longer pinned, a session it opens is
    /// refused, its commands go, and its registry tokens' subject is revoked in the same write.
    /// `Ok(false)` when there was no such node.
    pub fn remove_node(&self, id: &str, actor: &str, now: u64) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a write")?;
        let removed = txn.open_table(NODES)?.remove(id)?.is_some();
        if removed {
            append_audit(
                &txn,
                Some(id),
                actor,
                &format!("{actor} removed node {id}"),
                now,
            )?;
            txn.open_table(WORKLOADS)?.remove(id)?;
            txn.open_table(WORKLOAD_MEM)?.remove(id)?;
            settings::remove_node_in(&txn, id)?;
            token_keys::revoke_subject_in(&txn, &vk_hub_proto::token::node_subject(id), now)?;
            let (start, end) = command_range(id);
            txn.open_table(COMMANDS)?
                .retain_in(start.as_str()..end.as_str(), |_, _| false)?;
        }
        txn.commit().context("removing a node")?;
        Ok(removed)
    }

    /// [`Db::record_session_inventory`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_inventory(
        &self,
        id: &str,
        inventory: Inventory,
        durable: bool,
        now: u64,
    ) -> Result<bool> {
        self.record_session_inventory(id, None, inventory, durable, now)
    }

    /// Store an inventory `session` sent and return whether it renamed the node; one from a
    /// session superseded since is dropped ([`of_session`]). A nonempty hostname replaces the
    /// enrollment's. Write durably if `durable`, unless the inventory is
    /// unchanged: then only refresh `last_seen`, without a durable write.
    pub fn record_session_inventory(
        &self,
        id: &str,
        session: Option<u64>,
        inventory: Inventory,
        durable: bool,
        now: u64,
    ) -> Result<bool> {
        let inventory = display_safe_inventory(inventory);
        let tools = inventory.versions.tools.clone();
        let (renamed, new_files) = self.update_txn(now, id, |row, txn| {
            if !of_session(row.session, session) {
                return Ok(((false, false), Vec::new(), Durability::None));
            }
            let changed = row.inventory.as_ref() != Some(&inventory);
            let renamed = !inventory.hostname.is_empty() && row.hostname != inventory.hostname;
            if renamed {
                row.hostname = inventory.hostname.clone();
            }
            let before = row
                .inventory
                .as_ref()
                .and_then(|i| i.versions.tools.as_ref());
            let mut events = Vec::new();
            if let Some(event) = tools_check_event(before, tools.as_ref()) {
                events.push(("node".to_string(), event));
            }
            let new_files = tools.as_ref().is_some_and(|t| {
                !t.files.is_empty()
                    && before.is_none_or(|b| (&b.sha256, &b.files) != (&t.sha256, &t.files))
            });
            row.inventory = Some(inventory);
            row.inventory_session = session.or(row.session);
            row.last_seen = Some(now);
            row.heard_at = Some(now);
            if changed {
                if let Some(generation) = steer_fallback(row, self.fallback_in(txn)?.as_ref()) {
                    events.push(("hub".to_string(), fallback_event(row, generation)));
                }
                // Whether it takes them may have changed.
                let wanted = settings::wanted_in(txn, id, row)?;
                if let Some(generation) = settings::steer_settings(row, wanted) {
                    events.push(("hub".to_string(), settings::settings_event(generation)));
                }
            }
            let durability = if (changed && durable) || !events.is_empty() {
                Durability::Immediate
            } else {
                Durability::None
            };
            Ok(((renamed, new_files), events, durability))
        })?;
        if new_files && let Some(tools) = &tools {
            // Read after the write: two nodes reporting at once may both be told, or neither,
            // until one reports again; what `vk-hub nodes` derives is always current.
            let nodes = self.nodes()?;
            if let Some(event) = tools_output_event(id, tools, &nodes) {
                self.audit_node(Some(id), "hub", &event, now)?;
            }
        }
        Ok(renamed)
    }

    /// [`Db::record_session_heartbeat`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_heartbeat(&self, id: &str, heartbeat: Heartbeat, now: u64) -> Result<()> {
        self.record_session_heartbeat(id, None, heartbeat, now)
    }

    /// Store node `id`'s heartbeat from `session`, unless superseded since ([`of_session`]):
    /// a late one from an earlier session would replace the newer one and refresh `last_seen`.
    pub fn record_session_heartbeat(
        &self,
        id: &str,
        session: Option<u64>,
        heartbeat: Heartbeat,
        now: u64,
    ) -> Result<()> {
        let durability = if self.heartbeat_syncs(now) {
            Durability::Immediate
        } else {
            Durability::None
        };
        let mut heartbeat = bound_heartbeat(heartbeat);
        // Not kept on the row: counters and one heartbeat's measurements.
        heartbeat.usage = None;
        heartbeat.workload_mem_measured = None;
        // Kept apart from the row, as a lookup for the listed workloads.
        let mem = std::mem::take(&mut heartbeat.workload_mem_bytes);
        self.update_txn(now, id, |row, txn| {
            if !of_session(row.session, session) {
                return Ok(((), Vec::new(), Durability::None));
            }
            row.heartbeat = Some(heartbeat);
            row.heartbeat_at = Some(now);
            row.last_seen = Some(now);
            row.heard_at = Some(now);
            // Written only when it moved: a node repeats its figures between measurements.
            let mut table = txn.open_table(WORKLOAD_MEM)?;
            // One that does not decode is as good as none: this one replaces it.
            let stored = match table.get(id)? {
                Some(g) => decode::<BTreeMap<String, u64>>(g.value()).ok(),
                None => Some(BTreeMap::new()),
            };
            if stored.as_ref() != Some(&mem) {
                table.insert(id, encode(&mem)?.as_slice())?;
            }
            Ok(((), Vec::new(), durability))
        })
    }

    /// Whether the heartbeat written at `now` is to be durable: the first one
    /// [`HEARTBEAT_SYNC_SECS`] after the last that was. Claimed before the write, so two at
    /// once do not both sync.
    fn heartbeat_syncs(&self, now: u64) -> bool {
        let last = self.heartbeat_synced_at.load(Ordering::Relaxed);
        now.saturating_sub(last) >= HEARTBEAT_SYNC_SECS
            && self
                .heartbeat_synced_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// Record `event`, done by `actor`, in the audit log.
    pub fn audit(&self, actor: &str, event: &str, now: u64) -> Result<()> {
        self.audit_node(None, actor, event, now)
    }

    /// Record `event`, done by `actor`, in the audit log, as about `node`.
    pub fn audit_node(&self, node: Option<&str>, actor: &str, event: &str, now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        append_audit(&txn, node, actor, event, now)?;
        txn.commit().context("writing an audit line")
    }

    /// Record `events`, each its node, actor and text, in the audit log, all or none.
    pub fn audit_all(&self, events: &[(Option<String>, String, String)], now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        for (node, actor, event) in events {
            append_audit(&txn, node.as_deref(), actor, event, now)?;
        }
        txn.commit().context("writing audit lines")
    }

    /// Node `id`'s workloads, with their memory readings; `None` until a report listed them.
    #[cfg(test)]
    pub fn workloads(&self, id: &str) -> Result<Option<Workloads>> {
        let txn = self.db.begin_read().context("starting a read")?;
        workloads_in(&txn, id)
    }

    /// The nodes `pick` keeps of every node, by ID, each with its workloads as
    /// [`Db::workloads`] has them: all read at one moment, and only the picked ones' workloads
    /// read. Rows that do not decode are left out as [`Db::nodes`] leaves them out.
    pub fn nodes_with_workloads(
        &self,
        pick: impl FnOnce(Vec<(String, NodeRow)>) -> Result<Vec<(String, NodeRow)>>,
    ) -> Result<Vec<(String, NodeRow, Option<Workloads>)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        pick(nodes_in(&txn)?)?
            .into_iter()
            .map(|(id, row)| {
                let workloads = workloads_in(&txn, &id)?;
                Ok((id, row, workloads))
            })
            .collect()
    }

    /// [`Db::record_session_report`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_report(&self, id: &str, report: Report, now: u64) -> Result<()> {
        self.record_session_report(id, None, report, now)
    }

    /// Store node `id`'s report from `session` durably when changed, unless superseded since
    /// ([`of_session`]), with workloads stored separately and preserved when absent from the
    /// report. Audit changes to state, applied
    /// generation and what the node cannot carry out.
    ///
    /// After a hub restore, a node may report a newer generation. Reissue desired state one
    /// generation above the node's, since it ignores generations at or below the one applied.
    /// A hub with no desired state for the node — restored from a backup older than its
    /// steering, or after a hub of protocol version 1 rewrote the row — adopts what the node
    /// applied instead, so the node keeps the restrictions it was given. Changes an operator
    /// made in that state before the node reported what it applied are applied onto the node's,
    /// past its generation, rather than onto the defaults they were made on.
    pub fn record_session_report(
        &self,
        id: &str,
        session: Option<u64>,
        mut report: Report,
        now: u64,
    ) -> Result<()> {
        let workloads = report.workloads.take().map(|listed| {
            // Bounded again, as the node bounds them: what it sends is not trusted to be.
            let (kept, cut) =
                vk_hub_proto::bound_workloads(listed.into_iter().map(|w| (w, ())).collect());
            Workloads {
                listed: kept.into_iter().map(|(w, ())| w).collect(),
                omitted: report.workloads_omitted.saturating_add(cut),
                mem_bytes: BTreeMap::new(),
            }
        });
        report.workloads_omitted = 0;
        report.workloads_partial = false;
        let report = display_safe_report(report);
        self.update_txn(now, id, |row, txn| {
            if !of_session(row.session, session) {
                return Ok(((), Vec::new(), Durability::None));
            }
            let fallback = self.fallback_in(txn)?;
            let durability = if row.report.as_ref() == Some(&report) {
                Durability::None
            } else {
                Durability::Immediate
            };
            let mut events: Vec<(String, String)> = report_events(row.report.as_ref(), &report)
                .into_iter()
                .map(|e| ("node".to_string(), e))
                .collect();
            // A report without `applied` (a fresh node, or a session at protocol version 1)
            // leaves `set_on_defaults` for the next one that has it.
            let set = if report.applied.is_some() {
                row.set_on_defaults.take()
            } else {
                None
            };
            match (&row.desired, &report.applied, set) {
                (Some(ours), Some(theirs), Some(set)) => {
                    let mut merged = DesiredState {
                        generation: theirs.generation,
                        ceiling: if set.ceiling {
                            ours.ceiling
                        } else {
                            theirs.ceiling
                        },
                        acquisition: if set.acquisition {
                            ours.acquisition
                        } else {
                            theirs.acquisition
                        },
                        // The hub's alone to set, steered below: the Fallback and the settings.
                        egress: ours.egress.clone(),
                        settings: ours.settings.clone(),
                    };
                    let same = |s: &DesiredState| {
                        (
                            s.ceiling,
                            s.acquisition,
                            s.egress.clone(),
                            s.settings.clone(),
                        )
                    };
                    if ours.generation > theirs.generation && same(&merged) == same(ours) {
                        // Ours already carries the change past the node's generation, and may
                        // be in flight: it stands, as the generation must never go back.
                        merged.generation = ours.generation;
                    } else if merged != *theirs || ours.generation > theirs.generation {
                        merged.generation =
                            ours.generation.max(theirs.generation).saturating_add(1);
                        events.push((
                            "hub".to_string(),
                            format!(
                                "applied the operator's change onto the node's desired state, \
                                 generation {}",
                                merged.generation
                            ),
                        ));
                    } else if ours != theirs {
                        events.push((
                            "hub".to_string(),
                            format!(
                                "adopted the node's desired state, generation {}",
                                theirs.generation
                            ),
                        ));
                    }
                    row.desired = Some(merged);
                }
                (None, Some(applied), _) => {
                    events.push((
                        "hub".to_string(),
                        format!(
                            "adopted the node's desired state, generation {}",
                            applied.generation
                        ),
                    ));
                    row.desired = Some(applied.clone());
                }
                (Some(ours), Some(theirs), None) if theirs.generation > ours.generation => {
                    let desired = DesiredState {
                        generation: theirs.generation.saturating_add(1),
                        ..ours.clone()
                    };
                    events.push((
                        "hub".to_string(),
                        format!(
                            "the node applied generation {}, past this hub's {}: re-issued \
                             the desired state as generation {}",
                            theirs.generation, ours.generation, desired.generation
                        ),
                    ));
                    row.desired = Some(desired);
                }
                _ => {}
            }
            row.report = Some(report);
            row.report_session = session.or(row.session);
            if let Some(generation) = steer_fallback(row, fallback.as_ref()) {
                events.push(("hub".to_string(), fallback_event(row, generation)));
            }
            // The hub's settings stand over any the node applied: a hub restored from before
            // they changed, or one that adopted the node's state, sends its own.
            let wanted = settings::wanted_in(txn, id, row)?;
            if let Some(generation) = settings::steer_settings(row, wanted) {
                events.push(("hub".to_string(), settings::settings_event(generation)));
            }
            row.last_seen = Some(now);
            row.heard_at = Some(now);
            // Kept apart from the row, which carries their count.
            if let Some(workloads) = workloads {
                let total = u32::try_from(workloads.listed.len())
                    .unwrap_or(u32::MAX)
                    .saturating_add(workloads.omitted);
                row.workloads = Some(total);
                txn.open_table(WORKLOADS)?
                    .insert(id, encode(&workloads)?.as_slice())?;
            }
            let durability = if events.is_empty() {
                durability
            } else {
                Durability::Immediate
            };
            Ok(((), events, durability))
        })
    }

    /// Change what the hub wants of node `id` by `change`, from the defaults — no ceiling,
    /// acquisition running — when nothing was wanted yet, audited as `actor` doing `what`. A
    /// change takes the next generation after both the hub's and the one the node last reported
    /// applying, so it is newer to the node whatever the hub has forgotten; one that changes
    /// nothing is not stored. While the hub knows nothing the node applied, a change made on
    /// the defaults is recorded as set, even to a default value, so that
    /// [`Db::record_session_report`] applies it onto the node's state once reported. Returns
    /// the new desired state, or `None` when it was already so. A node only monitored is refused
    /// ([`MonitoringOnly`]).
    pub fn set_desired(
        &self,
        id: &str,
        change: DesiredChange,
        actor: &str,
        what: &str,
        now: u64,
    ) -> Result<Option<DesiredState>> {
        self.update_txn(now, id, |row, _| {
            steerable(id, row)?;
            let applied = row.report.as_ref().and_then(Report::applied_generation);
            let mut set = row
                .set_on_defaults
                .or_else(|| (row.desired.is_none() && applied.is_none()).then(SetFields::default));
            let before = row.desired.clone().unwrap_or(DEFAULT_DESIRED);
            let mut next = before.clone();
            let newly_set = match change {
                DesiredChange::Ceiling(ceiling) => {
                    next.ceiling = ceiling;
                    set.as_mut()
                        .is_some_and(|s| !std::mem::replace(&mut s.ceiling, true))
                }
                DesiredChange::Acquisition(acquisition) => {
                    next.acquisition = acquisition;
                    set.as_mut()
                        .is_some_and(|s| !std::mem::replace(&mut s.acquisition, true))
                }
            };
            if next == before && !newly_set {
                // The unchanged row is still written back, without an fsync.
                return Ok((None, Vec::new(), Durability::None));
            }
            next.generation = before
                .generation
                .max(applied.unwrap_or(0))
                .saturating_add(1);
            row.desired = Some(next.clone());
            row.set_on_defaults = set;
            let event = format!("{actor} {what} (generation {})", next.generation);
            Ok((
                Some(next),
                vec![(actor.to_string(), event)],
                Durability::Immediate,
            ))
        })
    }

    /// Issue `op` to node `id`, valid for `ttl`, audited as `actor`'s. The node must be
    /// enrolled and not only monitored ([`MonitoringOnly`]). Its commands settled longer than
    /// [`COMMAND_KEEP`] ago go in the same write.
    ///
    /// An update to a node a rollout still has to update is refused: it would race the one the
    /// rollout issues.
    pub fn issue_command(
        &self,
        id: &str,
        op: Operation,
        ttl: Duration,
        actor: &str,
        now: u64,
    ) -> Result<Command> {
        let txn = self.db.begin_write().context("starting a write")?;
        if matches!(op, Operation::Update { .. }) {
            fleet_update::refuse_held(&txn)?;
        }
        if matches!(op, Operation::Update { .. })
            && let Some((rollout, state)) = rollout_holding(&txn, id)?
        {
            bail!(
                "node {id} is in rollout {}, still {state}; abort it first, or let it finish",
                crate::rollout::short_id(&rollout)
            );
        }
        let command = insert_command(&txn, id, op, ttl, actor, now)?;
        txn.commit().context("issuing a command")?;
        Ok(command)
    }

    /// Node `id`'s commands still to deliver or finish, oldest first, leaving out those past
    /// their expiry that it never answered: it would only refuse them.
    pub fn pending_commands(&self, id: &str, now: u64) -> Result<Vec<Command>> {
        let mut rows = self.node_commands(id)?;
        rows.retain(|r| r.live(now));
        Ok(rows.into_iter().map(|r| r.command).collect())
    }

    /// Node `id`'s commands to send `session` now, oldest first: [`Db::pending_commands`],
    /// less the updates it has yet to report its inventory for. An unanswered update is refused
    /// here, never sent, as [`update_delivery`] says. Whether any was refused so.
    pub fn deliverable_commands(
        &self,
        id: &str,
        session: Option<u64>,
        now: u64,
    ) -> Result<(Vec<Command>, bool)> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some(node) = txn
            .open_table(NODES)?
            .get(id)?
            .map(|g| decode::<NodeRow>(g.value()))
            .transpose()?
        else {
            txn.abort().context("ending a read")?;
            return Ok((Vec::new(), false));
        };
        // The version this session reported, once it has.
        let running = node
            .inventory
            .as_ref()
            .filter(|_| of_session(node.inventory_session, session))
            .map(|i| i.versions.vk.clone());
        let mut rows = Vec::new();
        {
            let table = txn.open_table(COMMANDS)?;
            let (start, end) = command_range(id);
            for entry in table.range(start.as_str()..end.as_str())? {
                let (key, value) = entry?;
                rows.push((
                    key.value().to_string(),
                    decode::<CommandRow>(value.value())?,
                ));
            }
        }
        rows.retain(|(_, r)| r.live(now));
        rows.sort_by_key(|(_, r)| (r.seq, r.issued_at));
        let mut out = Vec::new();
        let mut refused = false;
        for (key, mut row) in rows {
            let (Operation::Update { version, .. }, None) = (&row.command.op, &row.outcome) else {
                out.push(row.command);
                continue;
            };
            let reason = match update_delivery(
                version,
                row.issued_on.as_deref(),
                running.as_deref(),
                "vk",
            ) {
                Delivery::Send => {
                    out.push(row.command);
                    continue;
                }
                Delivery::Hold => continue,
                Delivery::Withhold(reason) => reason,
            };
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
            txn.open_table(COMMANDS)?
                .insert(key.as_str(), encode(&row)?.as_slice())?;
            append_audit(&txn, Some(id), "hub", &event, now)?;
            refused = true;
        }
        if refused {
            txn.commit().context("refusing an update")?;
        } else {
            txn.abort().context("ending a read")?;
        }
        Ok((out, refused))
    }

    /// Every command of node `id`, oldest first.
    pub fn node_commands(&self, id: &str) -> Result<Vec<CommandRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(COMMANDS)?;
        let (start, end) = command_range(id);
        let mut out = Vec::new();
        for entry in table.range(start.as_str()..end.as_str())? {
            let (_, value) = entry?;
            out.push(decode::<CommandRow>(value.value())?);
        }
        out.sort_by_key(|r| (r.seq, r.issued_at));
        Ok(out)
    }

    /// [`Db::record_session_ack`] of no session the hub numbered.
    #[cfg(test)]
    pub fn record_ack(&self, id: &str, ack: &CommandAck, now: u64) -> Result<bool> {
        Ok(self
            .record_session_ack(id, None, ack, now)?
            .unwrap_or(false))
    }

    /// Store and audit node `id`'s outcome for command `ack.id`. Return `None` for a superseded
    /// session ([`of_session`]) so the node can resend the ack in its current session. Return
    /// `Some(false)` for duplicates, unknown commands and acks after the node's final outcome.
    /// A late ack can override the hub's outcome ([`CommandRow::by_hub`]).
    pub fn record_session_ack(
        &self,
        id: &str,
        session: Option<u64>,
        ack: &CommandAck,
        now: u64,
    ) -> Result<Option<bool>> {
        let key = format!("{id}/{}", ack.id);
        let outcome = display_safe_outcome(ack.outcome.clone());
        let txn = self.db.begin_write().context("starting a write")?;
        let recorded = txn
            .open_table(NODES)?
            .get(id)?
            .map(|g| decode::<NodeRow>(g.value()))
            .transpose()?
            .and_then(|r| r.session);
        if !of_session(recorded, session) {
            txn.abort().context("dropping a write")?;
            return Ok(None);
        }
        let news = {
            let mut table = txn.open_table(COMMANDS)?;
            let row = table
                .get(key.as_str())?
                .map(|g| decode::<CommandRow>(g.value()))
                .transpose()?;
            match row {
                // A late acceptance can replace the hub's refusal but cannot reopen a command
                // the node finished.
                Some(mut row)
                    if (row.pending() || row.by_hub) && row.outcome.as_ref() != Some(&outcome) =>
                {
                    row.outcome = Some(outcome.clone());
                    row.outcome_at = Some(now);
                    row.by_hub = false;
                    table.insert(key.as_str(), encode(&row)?.as_slice())?;
                    Some(row.command)
                }
                _ => None,
            }
        };
        // Acks are not paced: one that changes nothing must not cost a commit.
        let Some(command) = news else {
            txn.abort().context("dropping a write")?;
            return Ok(Some(false));
        };
        let event = format!(
            "command {} ({}): {}",
            command.id,
            operation_name(&command.op),
            outcome_text(&outcome)
        );
        append_audit(&txn, Some(id), "node", &event, now)?;
        txn.commit().context("recording an ack")?;
        Ok(Some(true))
    }

    /// Record release `sha256`, whose binary is already in place, audited as `actor`'s. A
    /// release already recorded is refused: its version is what nodes were told, and replacing
    /// it under a command in flight would change what that command means.
    pub fn add_release(&self, sha256: &str, row: &ReleaseRow, actor: &str) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        {
            let mut table = txn.open_table(RELEASES)?;
            if let Some(existing) = table.get(sha256)? {
                let existing = decode::<ReleaseRow>(existing.value())?;
                bail!(
                    "release {sha256} is already held, as {} {}",
                    existing.program(),
                    existing.version
                );
            }
            table.insert(sha256, encode(row)?.as_slice())?;
            let event = format!(
                "{actor} added release {} as {} {}",
                short(sha256),
                row.program(),
                row.version
            );
            append_audit(&txn, None, actor, &event, row.added_at)?;
        }
        txn.commit().context("recording a release")
    }

    pub fn release(&self, sha256: &str) -> Result<Option<ReleaseRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        txn.open_table(RELEASES)?
            .get(sha256)?
            .map(|g| decode::<ReleaseRow>(g.value()))
            .transpose()
    }

    /// Every release, newest first.
    pub fn releases(&self) -> Result<Vec<Release>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(RELEASES)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            out.push(Release {
                sha256: key.value().to_string(),
                row: decode(value.value())?,
            });
        }
        out.sort_by(|a, b| (b.row.added_at, &b.sha256).cmp(&(a.row.added_at, &a.sha256)));
        Ok(out)
    }

    /// The one release whose sha256 starts with `prefix`, of at least 8 lowercase hex digits.
    pub fn resolve_release(&self, prefix: &str) -> Result<Release> {
        if prefix.len() < 8
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            bail!(
                "{}: name a release by its sha256, or at least its first 8 hex digits",
                vk_hub_proto::display_safe(prefix)
            );
        }
        let mut found = self
            .releases()?
            .into_iter()
            .filter(|r| r.sha256.starts_with(prefix));
        match (found.next(), found.next()) {
            (Some(r), None) => Ok(r),
            (None, _) => bail!("there is no release {prefix}"),
            (Some(_), Some(_)) => bail!("{prefix} names more than one release; give more digits"),
        }
    }

    /// Forget release `sha256`, audited as `actor`'s, unless a command still to finish
    /// updates a node to it or a rollout of it is running or paused. `Ok(false)` when there
    /// was no such release.
    pub fn remove_release(&self, sha256: &str, actor: &str, now: u64) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a write")?;
        let removed = {
            for entry in txn.open_table(COMMANDS)?.iter()? {
                let (key, value) = entry?;
                let row = decode::<CommandRow>(value.value())?;
                if row.updates_to(sha256, now) {
                    let key = key.value();
                    bail!(
                        "node {} is still being updated to this release (command {})",
                        key.split_once('/').map_or(key, |(node, _)| node),
                        row.command.id
                    );
                }
            }
            for entry in txn.open_table(registries::REGISTRY_COMMANDS)?.iter()? {
                let (key, value) = entry?;
                let row = decode::<RegistryCommandRow>(value.value())?;
                if row.updates_to(sha256, now) {
                    let key = key.value();
                    bail!(
                        "registry {} is still being updated to this release (command {})",
                        key.split_once('/').map_or(key, |(id, _)| id),
                        row.command.id
                    );
                }
            }
            for entry in txn.open_table(relay_commands::RELAY_COMMANDS)?.iter()? {
                let (key, value) = entry?;
                let row = decode::<RelayCommandRow>(value.value())?;
                if row.updates_to(sha256, now) {
                    let key = key.value();
                    bail!(
                        "relay {} is still being updated to this release (command {})",
                        key.split_once('/').map_or(key, |(id, _)| id),
                        row.command.id
                    );
                }
            }
            if let Some(why) = target::keeps(&txn, sha256)? {
                bail!("{why}");
            }
            if let Some(why) = fleet_update::keeps(&txn, sha256)? {
                bail!("{why}");
            }
            for entry in txn.open_table(ROLLOUTS)?.iter()? {
                let (id, value) = entry?;
                let row = decode::<RolloutRow>(value.value())?;
                if row.release == sha256 && row.state.active() {
                    bail!(
                        "rollout {} of this release is {}",
                        crate::rollout::short_id(id.value()),
                        row.state.name()
                    );
                }
            }
            let removed = txn.open_table(RELEASES)?.remove(sha256)?.is_some();
            if removed {
                let event = format!("{actor} removed release {}", short(sha256));
                append_audit(&txn, None, actor, &event, now)?;
            }
            removed
        };
        txn.commit().context("removing a release")?;
        Ok(removed)
    }

    /// Whether node `id` has a command still to finish that updates it to `sha256`: the one
    /// thing a node's download of that release is allowed for.
    pub fn updating_to(&self, id: &str, sha256: &str, now: u64) -> Result<bool> {
        Ok(self
            .node_commands(id)?
            .iter()
            .any(|c| c.updates_to(sha256, now)))
    }

    /// Record rollout `id`, audited as `actor`'s, unless another is still running or paused:
    /// two rollouts at once would update the same nodes against each other.
    pub fn create_rollout(&self, id: &str, row: &RolloutRow, actor: &str) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        fleet_update::refuse_held(&txn)?;
        insert_rollout(&txn, id, row, actor)?;
        txn.commit().context("recording a rollout")
    }

    /// Every rollout, newest first.
    pub fn rollouts(&self) -> Result<Vec<(String, RolloutRow)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(ROLLOUTS)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            out.push((key.value().to_string(), decode(value.value())?));
        }
        out.sort_by(|a: &(String, RolloutRow), b| {
            (b.1.created_at, &b.0).cmp(&(a.1.created_at, &a.0))
        });
        Ok(out)
    }

    /// Rollout `id`, named in full.
    pub fn rollout(&self, id: &str) -> Result<Option<RolloutRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        txn.open_table(ROLLOUTS)?
            .get(id)?
            .map(|g| decode::<RolloutRow>(g.value()))
            .transpose()
    }

    /// The one rollout whose ID starts with `prefix`, of at least 4 lowercase hex digits.
    pub fn resolve_rollout(&self, prefix: &str) -> Result<(String, RolloutRow)> {
        self.find_rollout(prefix)?
            .with_context(|| format!("there is no rollout {prefix}"))
    }

    /// The rollout whose ID starts with `prefix`, or `None` when no rollout's does.
    pub fn find_rollout(&self, prefix: &str) -> Result<Option<(String, RolloutRow)>> {
        crate::rollout::check_prefix(prefix)?;
        let mut found = self
            .rollouts()?
            .into_iter()
            .filter(|(id, _)| id.starts_with(prefix));
        let first = found.next();
        if first.is_some() && found.next().is_some() {
            bail!("{prefix} names more than one rollout; give more digits");
        }
        Ok(first)
    }

    /// Advance rollout `id` by one [`crate::rollout::step`], committing commands, state and
    /// audit lines atomically. Do not judge timeouts before `not_before`. Return whether
    /// anything changed and which nodes received update commands. Only what a node's live
    /// session in `sessions` reported shows it updated. The rollout of a fleet update of a
    /// later format is left to the newer hub that drives it.
    pub fn advance_rollout(
        &self,
        id: &str,
        now: u64,
        not_before: u64,
        sessions: &dyn Sessions,
    ) -> Result<(bool, Vec<String>)> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some(mut row) = txn
            .open_table(ROLLOUTS)?
            .get(id)?
            .map(|g| decode::<RolloutRow>(g.value()))
            .transpose()?
        else {
            return Ok((false, Vec::new()));
        };
        if fleet_update::foreign_rollout(&txn, id)? {
            txn.abort().context("ending a read")?;
            return Ok((false, Vec::new()));
        }
        let before = row.clone();
        let facts = node_facts(
            &txn,
            row.nodes.iter().map(|n| (n.id.as_str(), &n.status)),
            sessions,
            now,
        )?;
        let effects = crate::rollout::step(&mut row, &facts, now, not_before);
        let actor = format!("rollout {}", crate::rollout::short_id(id));
        let release = release_in(&txn, &row.release)?;
        let mut issued = Vec::new();
        for effect in effects {
            match effect {
                Effect::Audit { node, event } => {
                    append_audit(&txn, node.as_deref(), &actor, &event, now)?;
                }
                Effect::Issue { index, resume } => {
                    let Some(release) = &release else {
                        bail!("rollout {id}'s release {} is gone", row.release);
                    };
                    let Some(node) = row.nodes.get_mut(index) else {
                        continue;
                    };
                    let op = crate::ops::update_operation(
                        release,
                        row.force,
                        Some(row.node_timeout_secs),
                    );
                    // The drain's window: past it, a node still draining calls it off.
                    let ttl = Duration::from_secs(row.drain_timeout_secs);
                    let command = insert_command(&txn, &node.id, op, ttl, &actor, now)?;
                    node.status = NodeStatus::Updating {
                        command: command.id,
                        since: now,
                        resume,
                        drained_at: None,
                    };
                    issued.push(node.id.clone());
                }
            }
        }
        if row == before {
            // Nothing to write: no commit, which would cost a durable write every pass.
            txn.abort().context("ending a rollout's read")?;
            return Ok((false, issued));
        }
        txn.open_table(ROLLOUTS)?
            .insert(id, encode(&row)?.as_slice())?;
        txn.commit().context("advancing a rollout")?;
        Ok((true, issued))
    }

    /// Pause, resume or abort rollout `id`, audited as `actor`'s. Returns it as it now is.
    pub fn steer_rollout(
        &self,
        id: &str,
        action: RolloutAction,
        actor: &str,
        now: u64,
    ) -> Result<RolloutRow> {
        let txn = self.db.begin_write().context("starting a write")?;
        if let Some(plan) = fleet_update::find_holder(&txn, |plan, held| {
            (held.rollout.as_deref() == Some(id)).then_some(plan)
        })? {
            bail!(
                "rollout {} is fleet update {}'s; pause, resume or abort that instead",
                crate::rollout::short_id(id),
                crate::rollout::short_id(&plan)
            );
        }
        let row = {
            let mut table = txn.open_table(ROLLOUTS)?;
            let Some(mut row) = table
                .get(id)?
                .map(|g| decode::<RolloutRow>(g.value()))
                .transpose()?
            else {
                bail!("there is no rollout {id}");
            };
            row.state = match (action, &row.state) {
                (RolloutAction::Pause, RolloutState::Running) => RolloutState::Paused {
                    reason: format!("paused by {actor}"),
                },
                (RolloutAction::Resume, RolloutState::Paused { .. }) => RolloutState::Running,
                (RolloutAction::Abort, s) if s.active() => RolloutState::Aborted {
                    reason: format!("aborted by {actor}"),
                },
                (_, s) => {
                    return Err(RolloutConflict {
                        id: id.to_string(),
                        state: s.name(),
                        action,
                    }
                    .into());
                }
            };
            table.insert(id, encode(&row)?.as_slice())?;
            let event = format!(
                "{actor} {} rollout {}",
                action.done(),
                crate::rollout::short_id(id)
            );
            append_audit(&txn, None, actor, &event, now)?;
            row
        };
        txn.commit().context("steering a rollout")?;
        Ok(row)
    }

    /// Delete rollout `id` under `rule` and audit as `actor`, unless
    /// [`RolloutRow::undeletable`] refuses it. Return the row before deletion, or `None`
    /// if it does not exist.
    pub fn delete_rollout(
        &self,
        id: &str,
        rule: DeleteRule,
        actor: &str,
        now: u64,
    ) -> Result<Option<RolloutRow>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let row = {
            let mut table = txn.open_table(ROLLOUTS)?;
            let Some(row) = table
                .get(id)?
                .map(|g| decode::<RolloutRow>(g.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            if let Some(kept) = RolloutUndeletable::of(id, &row, rule) {
                return Err(kept.into());
            }
            if target::awaits(&txn, id)? {
                bail!(
                    "rollout {} has not been taken in by the target it was started for yet; \
                     try again in a few seconds",
                    crate::rollout::short_id(id)
                );
            }
            if let Some(plan) = fleet_update::rollout_owner(&txn, id)? {
                bail!(
                    "rollout {} is fleet update {}'s, which has yet to take its outcome in; \
                     try again once that fleet update ends",
                    crate::rollout::short_id(id),
                    crate::rollout::short_id(&plan)
                );
            }
            table.remove(id)?;
            let event = format!(
                "{actor} deleted rollout {} of vk {}",
                crate::rollout::short_id(id),
                row.version
            );
            append_audit(&txn, None, actor, &event, now)?;
            row
        };
        txn.commit().context("deleting a rollout")?;
        Ok(Some(row))
    }

    /// The last `limit` audit lines, oldest first, of one node or of all.
    #[cfg(test)]
    pub fn audits(&self, node: Option<&str>, limit: usize) -> Result<Vec<AuditRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(AUDIT)?;
        let mut out = Vec::new();
        match node {
            None => {
                for entry in table.iter()?.rev().take(limit) {
                    out.push(decode::<AuditRow>(entry?.1.value())?);
                }
            }
            Some(node) => {
                let index = txn.open_table(AUDIT_BY_NODE)?;
                for entry in index.range((node, 0)..=(node, u64::MAX))?.rev().take(limit) {
                    let seq = entry?.0.value().1;
                    if let Some(row) = table.get(seq)? {
                        out.push(decode::<AuditRow>(row.value())?);
                    }
                }
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Issue a single-use sign-in link's token for the web UI, for `role`, valid for `ttl`.
    /// Returns the token — shown once, stored only as its hash — and when it expires. Expired
    /// ones are swept in the same write.
    pub fn create_login(
        &self,
        role: Role,
        ttl: Duration,
        actor: &str,
        now: u64,
    ) -> Result<(String, u64)> {
        if ttl.is_zero() || ttl > MAX_LOGIN_TTL {
            bail!(
                "a sign-in link's lifetime must be between 1s and {}h",
                MAX_LOGIN_TTL.as_secs() / 3600
            );
        }
        let token = format!("{LOGIN_PREFIX}{}", crate::random_hex(32)?);
        let expires_at = now.saturating_add(ttl.as_secs());
        let txn = self.db.begin_write().context("starting a write")?;
        {
            let mut table = txn.open_table(UI_LOGINS)?;
            table.retain(|_, value| decode::<LoginRow>(value).is_ok_and(|r| r.expires_at > now))?;
            let row = LoginRow {
                role,
                issued_by: actor.to_string(),
                expires_at,
            };
            table.insert(token_key(&token).as_str(), encode(&row)?.as_slice())?;
        }
        append_audit(
            &txn,
            None,
            actor,
            &format!(
                "{actor} issued a sign-in link for the {} role, valid for {}s",
                role.name(),
                ttl.as_secs()
            ),
            now,
        )?;
        txn.commit().context("storing a sign-in link")?;
        Ok((token, expires_at))
    }

    /// Spend sign-in token `token` on a new web UI session. Returns the session's secret — the
    /// cookie, stored only as its hash — and the session, or `None` for a token that is
    /// unknown, spent or expired. Looked up in a read first, as an enrollment token is, so a
    /// guess costs no write.
    pub fn redeem_login(&self, token: &str, now: u64) -> Result<Option<(String, UiSession)>> {
        let key = token_key(token);
        {
            let txn = self.db.begin_read().context("starting a read")?;
            let live = txn
                .open_table(UI_LOGINS)?
                .get(key.as_str())?
                .map(|g| decode::<LoginRow>(g.value()))
                .transpose()?
                .is_some_and(|row| row.expires_at > now);
            if !live {
                return Ok(None);
            }
        }
        let txn = self.db.begin_write().context("starting a write")?;
        let session = {
            let row = txn
                .open_table(UI_LOGINS)?
                .remove(key.as_str())?
                .map(|g| decode::<LoginRow>(g.value()))
                .transpose()?;
            match row {
                Some(login) if login.expires_at > now => {
                    let secret = crate::random_hex(32)?;
                    let session_key = token_key(&secret);
                    let row = UiSessionRow {
                        role: login.role,
                        issued_by: login.issued_by,
                        created_at: now,
                        expires_at: now.saturating_add(UI_SESSION_TTL.as_secs()),
                        identity: None,
                    };
                    let mut sessions = txn.open_table(UI_SESSIONS)?;
                    sessions.retain(|_, value| {
                        decode::<UiSessionRow>(value).is_ok_and(|r| r.expires_at > now)
                    })?;
                    sessions.insert(session_key.as_str(), encode(&row)?.as_slice())?;
                    let session = UiSession::new(&session_key, row);
                    let event = format!(
                        "{} signed in with a link {} issued",
                        session.principal(),
                        session.issued_by
                    );
                    append_audit(&txn, None, &session.principal(), &event, now)?;
                    Some((secret, session))
                }
                _ => None,
            }
        };
        txn.commit().context("opening a web UI session")?;
        Ok(session)
    }

    /// Open a web UI session for `identity`, signed in by the OIDC provider `issuer`.
    /// Use the grant for its verified `email`, if any, then fall back to [`ANYONE`]'s, then
    /// to the default role ([`Self::with_oidc_default_role`]).
    /// Read the grant and open the session in one write transaction, ordering sign-in
    /// before or after each grant change and its session sweep. Beyond [`MAX_OIDC_SESSIONS`]
    /// live sessions for `identity`, end its oldest without auditing the eviction.
    /// Audit the sign-in unless only [`ANYONE`]'s grant or the default role admits it and
    /// `audit_anyone` declines.
    /// Return the secret (the cookie, stored only as a hash) and session, or `None`
    /// when no grant admits the sign-in.
    pub fn create_oidc_session(
        &self,
        email: Option<&str>,
        identity: &str,
        issuer: &str,
        now: u64,
        audit_anyone: impl FnOnce() -> bool,
    ) -> Result<Option<(String, UiSession)>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let Some((role, by_anyone)) =
            oidc_role_in(&txn.open_table(ACCOUNTS)?, email, self.oidc_default_role)?
        else {
            return Ok(None);
        };
        let secret = crate::random_hex(32)?;
        let key = token_key(&secret);
        let row = UiSessionRow {
            role,
            issued_by: issuer.to_string(),
            created_at: now,
            expires_at: now.saturating_add(UI_SESSION_TTL.as_secs()),
            identity: Some(identity.to_string()),
        };
        {
            let mut sessions = txn.open_table(UI_SESSIONS)?;
            // One pass drops what has expired or does not decode, and finds `identity`'s.
            let mut own = Vec::new();
            sessions.retain(|key, value| match decode::<UiSessionRow>(value) {
                Ok(r) if r.expires_at > now => {
                    if r.identity.as_deref() == Some(identity) {
                        own.push((r.created_at, key.to_string()));
                    }
                    true
                }
                _ => false,
            })?;
            own.sort();
            let past_cap = (own.len() + 1).saturating_sub(MAX_OIDC_SESSIONS);
            for (_, oldest) in &own[..past_cap] {
                sessions.remove(oldest.as_str())?;
            }
            sessions.insert(key.as_str(), encode(&row)?.as_slice())?;
        }
        let session = UiSession::new(&key, row);
        if !by_anyone || audit_anyone() {
            let event = format!(
                "{} signed in as {identity} through {issuer}",
                session.principal()
            );
            append_audit(&txn, None, &session.principal(), &event, now)?;
        }
        txn.commit().context("opening a web UI session")?;
        Ok(Some((secret, session)))
    }

    /// The live web UI session whose cookie is `secret`.
    pub fn ui_session(&self, secret: &str, now: u64) -> Result<Option<UiSession>> {
        let key = token_key(secret);
        let txn = self.db.begin_read().context("starting a read")?;
        let row = match txn.open_table(UI_SESSIONS)?.get(key.as_str())? {
            Some(value) => match decode::<UiSessionRow>(value.value()) {
                Ok(row) => Some(row),
                // As in the listing: one that does not decode opens nothing.
                Err(e) => {
                    eprintln!("vk-hub: warning: a web UI session row does not decode: {e:#}");
                    None
                }
            },
            None => None,
        };
        Ok(row
            .filter(|r| r.expires_at > now)
            .map(|r| UiSession::new(&key, r)))
    }

    /// Every live web UI session, oldest first.
    pub fn ui_sessions(&self, now: u64) -> Result<Vec<UiSession>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(UI_SESSIONS)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            // One that does not decode opens nothing, and goes at the next write that sweeps.
            let row = match decode::<UiSessionRow>(value.value()) {
                Ok(row) => row,
                Err(e) => {
                    eprintln!("vk-hub: warning: skipping a web UI session row: {e:#}");
                    continue;
                }
            };
            if row.expires_at > now {
                out.push(UiSession::new(key.value(), row));
            }
        }
        out.sort_by_key(|s| s.created_at);
        Ok(out)
    }

    /// End every web UI session listed as `id` — more than one where they share it — or every
    /// one with `None`, audited as `actor`'s. Returns how many ended.
    pub fn end_ui_sessions(&self, id: Option<&str>, actor: &str, now: u64) -> Result<usize> {
        self.end_sessions(
            |_, session| id.is_none_or(|id| id == session.id),
            actor,
            now,
        )
    }

    /// End the web UI session whose cookie is `secret`, audited as `actor`'s. Returns how many
    /// ended: one, or none for a session already gone.
    pub fn end_ui_session(&self, secret: &str, actor: &str, now: u64) -> Result<usize> {
        let key = token_key(secret);
        self.end_sessions(|k, _| k == key, actor, now)
    }

    /// End the sessions `ends` picks by key and session, dropping every row that does not
    /// decode on the way.
    fn end_sessions(
        &self,
        ends: impl Fn(&str, &UiSession) -> bool,
        actor: &str,
        now: u64,
    ) -> Result<usize> {
        let txn = self.db.begin_write().context("starting a write")?;
        let ended = end_sessions_in(&txn, ends, actor, now)?;
        txn.commit().context("ending web UI sessions")?;
        Ok(ended)
    }

    /// The role [`Self::create_oidc_session`] opens a session in for `email`.
    #[cfg(test)]
    pub fn oidc_role(&self, email: Option<&str>) -> Result<Option<Role>> {
        let txn = self.db.begin_read().context("starting a read")?;
        Ok(
            oidc_role_in(&txn.open_table(ACCOUNTS)?, email, self.oidc_default_role)?
                .map(|(role, _)| role),
        )
    }

    /// End OIDC sessions whose roles exceed what their identities now get from grants and
    /// the default role. Called at startup to apply a default lowered or removed while the
    /// hub was stopped. Audit as `actor` and return the number of live sessions ended.
    pub fn end_oidc_sessions_above_grants(&self, actor: &str, now: u64) -> Result<usize> {
        let txn = self.db.begin_write().context("starting a write")?;
        let grants = grants_in(&txn.open_table(ACCOUNTS)?)?;
        let ended = end_sessions_in(
            &txn,
            |_, s| {
                s.identity.as_deref().is_some_and(|who| {
                    let who = who.to_ascii_lowercase();
                    Some(s.role) > granted_role(&grants, Some(&who), self.oidc_default_role)
                })
            },
            actor,
            now,
        )?;
        txn.commit().context("ending web UI sessions")?;
        Ok(ended)
    }

    /// Every grant, by address, [`ANYONE`] first.
    pub fn accounts(&self) -> Result<Vec<(String, AccountRow)>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(ACCOUNTS)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            out.push((key.value().to_string(), decode(value.value())?));
        }
        Ok(out)
    }

    /// [`Self::change_account`] granting `role`.
    #[cfg(test)]
    pub fn grant_account(
        &self,
        email: &str,
        role: Role,
        actor: &str,
        now: u64,
    ) -> Result<AccountChange> {
        self.change_account(email, Some(role), false, actor, now)
    }

    /// [`Self::change_account`] revoking.
    #[cfg(test)]
    pub fn revoke_account(&self, email: &str, actor: &str, now: u64) -> Result<AccountChange> {
        self.change_account(email, None, false, actor, now)
    }

    /// Grant `role` to `email` — an address, or [`ANYONE`], as [`account_key`] takes them —
    /// replacing the role it had, or remove its grant with `None`, audited as `actor`'s.
    /// [`ANYONE`] may only be a viewer. Sessions the grant covered that hold more than a
    /// sign-in now gets end with it, so a lowered role takes effect at once. With
    /// `keep_an_operator`, a change that would take the operator role from the last address
    /// granted it is refused with [`LastOperator`], in the same transaction.
    pub fn change_account(
        &self,
        email: &str,
        role: Option<Role>,
        keep_an_operator: bool,
        actor: &str,
        now: u64,
    ) -> Result<AccountChange> {
        if email == ANYONE && role.is_some_and(|r| r != Role::Viewer) {
            bail!(
                "{ANYONE} may only be granted the viewer role: it admits anyone the provider signs in"
            );
        }
        let email = email.to_ascii_lowercase();
        let email = email.as_str();
        let txn = self.db.begin_write().context("starting a write")?;
        let (previous, grants) = {
            let mut table = txn.open_table(ACCOUNTS)?;
            let previous = table
                .get(email)?
                .map(|g| decode::<AccountRow>(g.value()))
                .transpose()?
                .map(|row| row.role);
            if previous == role {
                return Ok(AccountChange { previous, ended: 0 });
            }
            match role {
                Some(role) => {
                    let row = AccountRow {
                        role,
                        granted_by: actor.to_string(),
                        granted_at: now,
                    };
                    table.insert(email, encode(&row)?.as_slice())?;
                }
                None => {
                    table.remove(email)?;
                }
            }
            (previous, grants_in(&table)?)
        };
        // Dropping the transaction leaves the grant as it was.
        if keep_an_operator
            && previous == Some(Role::Operator)
            && !grants.values().any(|&r| r == Role::Operator)
        {
            return Err(LastOperator.into());
        }
        let event = match (previous, role) {
            (None, Some(r)) => format!("{actor} granted {email} the {} role", r.name()),
            (Some(p), Some(r)) => format!(
                "{actor} granted {email} the {} role, replacing {}",
                r.name(),
                p.name()
            ),
            // `(None, None)` is unchanged, and returned above.
            (p, None) => format!(
                "{actor} revoked {email}'s grant of the {} role",
                p.map_or("no", Role::name)
            ),
        };
        append_audit(&txn, None, actor, &event, now)?;
        // The sessions the grant covers — every one opened through OIDC for [`ANYONE`]'s —
        // that hold more than a sign-in as their identity now gets, the default role
        // included.
        let ended = end_sessions_in(
            &txn,
            |_, s| {
                let Some(who) = s.identity.as_deref() else {
                    return false;
                };
                let covered = email == ANYONE || who.eq_ignore_ascii_case(email);
                let who = who.to_ascii_lowercase();
                covered && Some(s.role) > granted_role(&grants, Some(&who), self.oidc_default_role)
            },
            actor,
            now,
        )?;
        txn.commit().context("changing a grant")?;
        Ok(AccountChange { previous, ended })
    }

    /// Void every unspent sign-in link, recorded as `actor`'s doing. Returns how many.
    pub fn end_ui_logins(&self, actor: &str, now: u64) -> Result<usize> {
        let txn = self.db.begin_write().context("starting a write")?;
        let mut live = 0;
        txn.open_table(UI_LOGINS)?.retain(|_, value| {
            // An expired one goes silently: it had ended already.
            live += usize::from(decode::<LoginRow>(value).is_ok_and(|r| r.expires_at > now));
            false
        })?;
        if live > 0 {
            let event = format!("{actor} voided {live} unspent sign-in link(s)");
            append_audit(&txn, None, actor, &event, now)?;
        }
        txn.commit().context("voiding sign-in links")?;
        Ok(live)
    }

    /// Up to `limit` audit lines older than sequence number `before` — all of them for
    /// `None` — of one node or of all, newest first, each with its sequence number for the
    /// next page.
    pub fn audit_page(
        &self,
        node: Option<&str>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, AuditRow)>> {
        let before = before.unwrap_or(u64::MAX);
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(AUDIT)?;
        let mut out = Vec::new();
        match node {
            None => {
                for entry in table.range(..before)?.rev().take(limit) {
                    let (seq, value) = entry?;
                    out.push((seq.value(), decode::<AuditRow>(value.value())?));
                }
            }
            Some(node) => {
                let index = txn.open_table(AUDIT_BY_NODE)?;
                for entry in index.range((node, 0)..(node, before))?.rev().take(limit) {
                    let seq = entry?.0.value().1;
                    if let Some(row) = table.get(seq)? {
                        out.push((seq, decode::<AuditRow>(row.value())?));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Replace node `id`'s pools with at most [`MAX_NODE_POOLS`], audited as `actor`.
    /// Return whether the pools changed.
    pub fn set_pools(&self, id: &str, pools: &[String], actor: &str, now: u64) -> Result<bool> {
        if let Some(bad) = pools.iter().find(|p| !valid_name(p)) {
            return Err(PoolsRefused(format!(
                "{bad:?} is not a pool's name: 1 to {MAX_NAME} ASCII letters, digits, '.', '_' \
                 and '-', starting with a letter or digit"
            ))
            .into());
        }
        // Lane selections reject bare node IDs as pool names.
        if let Some(bad) = pools.iter().find(|p| vk_hub_proto::valid_id(p)) {
            return Err(PoolsRefused(format!("{bad:?} is a node ID, not a pool's name")).into());
        }
        let mut pools = pools.to_vec();
        pools.sort();
        pools.dedup();
        if pools.len() > MAX_NODE_POOLS {
            let why = format!("a node is in at most {MAX_NODE_POOLS} pools");
            return Err(PoolsRefused(why).into());
        }
        self.update_txn(now, id, |row, _| {
            if row.pools == pools {
                return Ok((false, Vec::new(), Durability::Immediate));
            }
            row.pools = pools.clone();
            let event = if pools.is_empty() {
                format!("{actor} took node {id} out of every pool")
            } else {
                format!("{actor} put node {id} in pools {}", pools.join(", "))
            };
            Ok((
                true,
                vec![(actor.to_string(), event)],
                Durability::Immediate,
            ))
        })
    }

    /// Rewrite a node's row and append the `(actor, event)` audit pairs returned by `change`
    /// in one transaction. `change` can write other tables and selects the durability.
    /// Return [`NotEnrolled`] if the node was removed: the hub no longer recognizes its
    /// session.
    fn update_txn<R>(
        &self,
        now: u64,
        id: &str,
        change: impl FnOnce(
            &mut NodeRow,
            &redb::WriteTransaction,
        ) -> Result<(R, Vec<(String, String)>, Durability)>,
    ) -> Result<R> {
        let mut txn = self.db.begin_write().context("starting a write")?;
        let (out, durability) = {
            let mut table = txn.open_table(NODES)?;
            let mut row = match table.get(id)? {
                Some(g) => decode::<NodeRow>(g.value())?,
                None => return Err(NotEnrolled(id.to_string()).into()),
            };
            let (out, events, durability) = change(&mut row, &txn)?;
            table.insert(id, encode(&row)?.as_slice())?;
            for (actor, event) in events {
                append_audit(&txn, Some(id), &actor, &event, now)?;
            }
            (out, durability)
        };
        txn.set_durability(durability)
            .context("setting a write's durability")?;
        txn.commit().context("updating a node")?;
        Ok(out)
    }
}

/// Change node `row`'s desired state by `change`, as [`Db::set_desired`] makes a change: the next
/// generation past both the hub's and the node's, and on the defaults recorded as such. `Some`
/// with the new generation if that changed it. A node only monitored is left alone: it reads no
/// desired state.
fn steer(row: &mut NodeRow, change: impl FnOnce(&mut DesiredState)) -> Option<u64> {
    if row.protocol.is_some_and(|v| v < STEERING) {
        return None;
    }
    let before = row.desired.clone().unwrap_or(DEFAULT_DESIRED);
    let mut next = before.clone();
    change(&mut next);
    if next == before {
        return None;
    }
    let applied = row.report.as_ref().and_then(Report::applied_generation);
    if row.desired.is_none() && applied.is_none() && row.set_on_defaults.is_none() {
        row.set_on_defaults = Some(SetFields::default());
    }
    next.generation = before
        .generation
        .max(applied.unwrap_or(0))
        .saturating_add(1);
    let generation = next.generation;
    row.desired = Some(next);
    Some(generation)
}

/// Give node `row` the Fallback egress layer `fallback` in its desired state when it enforces
/// one, and none otherwise ([`steer`]).
fn steer_fallback(
    row: &mut NodeRow,
    fallback: Option<&vk_hub_proto::egress::HubEgress>,
) -> Option<u64> {
    let enforces = row.inventory.as_ref().is_some_and(|i| i.egress_fallback);
    let wanted = fallback.filter(|_| enforces).cloned();
    steer(row, |d| d.egress = wanted)
}

/// The audit line for [`steer_fallback`] having moved `row` to `generation`.
fn fallback_event(row: &NodeRow, generation: u64) -> String {
    match row.desired.as_ref().and_then(|d| d.egress.as_ref()) {
        Some(_) => format!(
            "set the egress Fallback for the node's gitlab-runner jobs (generation {generation})"
        ),
        None => format!(
            "lifted the egress Fallback for the node's gitlab-runner jobs (generation {generation})"
        ),
    }
}

impl Db {
    /// The Fallback egress layer for gitlab-runner's jobs, in `txn`: `None` with `[jobs]
    /// egress_rules` off.
    fn fallback_in(
        &self,
        txn: &redb::WriteTransaction,
    ) -> Result<Option<vk_hub_proto::egress::HubEgress>> {
        if !self.egress_rules {
            return Ok(None);
        }
        egress_rules::fallback_in(txn).map(Some)
    }

    /// Steer every node's Fallback in `txn` ([`steer_fallback`]), audited as the hub's; the
    /// nodes it changed.
    fn steer_fallbacks_in(&self, txn: &redb::WriteTransaction, now: u64) -> Result<Vec<String>> {
        let fallback = self.fallback_in(txn)?;
        let mut changed = Vec::new();
        {
            let mut table = txn.open_table(NODES)?;
            let mut rows = Vec::new();
            for entry in table.iter()? {
                let (id, row) = entry?;
                rows.push((id.value().to_string(), decode::<NodeRow>(row.value())?));
            }
            for (id, mut row) in rows {
                if let Some(generation) = steer_fallback(&mut row, fallback.as_ref()) {
                    table.insert(id.as_str(), encode(&row)?.as_slice())?;
                    changed.push((id, fallback_event(&row, generation)));
                }
            }
        }
        for (id, event) in &changed {
            append_audit(txn, Some(id), "hub", event, now)?;
        }
        Ok(changed.into_iter().map(|(id, _)| id).collect())
    }

    /// Steer every node's Fallback to what the rules and `[jobs] egress_rules` make it now, as
    /// the hub starts; the nodes it changed.
    pub fn steer_fallbacks(&self, now: u64) -> Result<Vec<String>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let changed = self.steer_fallbacks_in(&txn, now)?;
        txn.commit().context("steering the egress Fallback")?;
        Ok(changed)
    }
}

/// What the hub wants of a node it has asked nothing of.
const DEFAULT_DESIRED: DesiredState = DesiredState {
    generation: 0,
    ceiling: None,
    acquisition: Acquisition::Run,
    egress: None,
    settings: BTreeMap::new(),
};

/// Issue `op` to node `id` inside `txn`, valid for `ttl`, audited as `actor`'s; see
/// [`Db::issue_command`].
fn insert_command(
    txn: &redb::WriteTransaction,
    id: &str,
    op: Operation,
    ttl: Duration,
    actor: &str,
    now: u64,
) -> Result<Command> {
    let node = txn
        .open_table(NODES)?
        .get(id)?
        .map(|g| decode::<NodeRow>(g.value()))
        .transpose()?;
    let Some(node) = node else {
        return Err(NotEnrolled(id.to_string()).into());
    };
    steerable(id, &node)?;
    if let (Operation::Tools { .. }, Some(version)) = (&op, node.protocol)
        && version < vk_hub_proto::TOOLS
    {
        return Err(ToolsUnsupported {
            id: id.to_string(),
            version,
        }
        .into());
    }
    let command = Command {
        id: crate::random_hex(vk_hub_proto::ID_BYTES)?,
        expires_at: now.saturating_add(ttl.as_secs()),
        op,
    };
    let issued_on = match &command.op {
        Operation::Update { .. } => node.inventory.as_ref().map(|i| i.versions.vk.clone()),
        _ => None,
    };
    let mut row = CommandRow {
        command: command.clone(),
        issued_at: now,
        seq: 0,
        outcome: None,
        outcome_at: None,
        issued_on,
        by_hub: false,
    };
    let awaited = fleet_update::awaited(txn, id)?;
    let mut commands = txn.open_table(COMMANDS)?;
    let (start, end) = command_range(id);
    commands.retain_in(start.as_str()..end.as_str(), |_, value| {
        decode::<CommandRow>(value).map_or(true, |r| {
            awaited.contains(&r.command.id) || !r.settled_before(now, COMMAND_KEEP)
        })
    })?;
    for entry in commands.range(start.as_str()..end.as_str())? {
        let seq = decode::<CommandRow>(entry?.1.value())?.seq;
        row.seq = row.seq.max(seq.saturating_add(1));
    }
    let key = format!("{id}/{}", command.id);
    commands.insert(key.as_str(), encode(&row)?.as_slice())?;
    let event = format!(
        "{actor} issued {} (command {})",
        operation_name(&command.op),
        command.id
    );
    append_audit(txn, Some(id), actor, &event, now)?;
    Ok(command)
}

/// Refuse, inside `txn`, while a rollout is running or paused.
fn refuse_active_rollout(txn: &redb::WriteTransaction) -> Result<()> {
    for entry in txn.open_table(ROLLOUTS)?.iter()? {
        let (other, value) = entry?;
        let other_row = decode::<RolloutRow>(value.value())?;
        if other_row.state.active() {
            bail!(
                "rollout {} is still {}; abort it, or let it finish, first",
                crate::rollout::short_id(other.value()),
                other_row.state.name()
            );
        }
    }
    Ok(())
}

/// [`Db::create_rollout`] inside `txn`.
fn insert_rollout(
    txn: &redb::WriteTransaction,
    id: &str,
    row: &RolloutRow,
    actor: &str,
) -> Result<()> {
    // Checked here, in the write: a release removed since it was looked up is gone.
    if txn
        .open_table(RELEASES)?
        .get(row.release.as_str())?
        .is_none()
    {
        bail!("there is no release {}", row.release);
    }
    refuse_active_rollout(txn)?;
    txn.open_table(ROLLOUTS)?
        .insert(id, encode(row)?.as_slice())?;
    let event = format!(
        "{actor} started rollout {} of vk {} ({}) to {} node(s), {} skipped from the \
         start, batches of {}{}, at most {} failure(s)",
        crate::rollout::short_id(id),
        row.version,
        short(&row.release),
        row.nodes.len(),
        row.nodes
            .iter()
            .filter(|n| matches!(n.status, NodeStatus::Skipped { .. }))
            .count(),
        row.batch,
        if row.canary_per_profile {
            " after a canary per profile"
        } else {
            ""
        },
        row.max_failures
    );
    append_audit(txn, None, actor, &event, row.created_at)?;
    Ok(())
}

/// The running or paused rollout that still has node `id` to update, by ID, with its state's
/// name.
fn rollout_holding(
    txn: &redb::WriteTransaction,
    id: &str,
) -> Result<Option<(String, &'static str)>> {
    for entry in txn.open_table(ROLLOUTS)?.iter()? {
        let (key, value) = entry?;
        let row = decode::<RolloutRow>(value.value())?;
        if row.state.active()
            && row.nodes.iter().any(|n| {
                n.id == id && matches!(n.status, NodeStatus::Pending | NodeStatus::Updating { .. })
            })
        {
            return Ok(Some((key.value().to_string(), row.state.name())));
        }
    }
    Ok(None)
}

/// Facts from `txn` at `now` for the supplied node IDs and their rollout or target-update
/// statuses, excluding removed nodes, each stale unless of its live session in `sessions`.
/// Used by [`crate::rollout::step`] or [`crate::rollout::judge`].
fn node_facts<'a>(
    txn: &redb::WriteTransaction,
    nodes_of: impl IntoIterator<Item = (&'a str, &'a NodeStatus)>,
    sessions: &dyn Sessions,
    now: u64,
) -> Result<std::collections::HashMap<String, Facts>> {
    let nodes = txn.open_table(NODES)?;
    let commands = txn.open_table(COMMANDS)?;
    let workloads = txn.open_table(WORKLOADS)?;
    let mut facts = std::collections::HashMap::new();
    for (id, status) in nodes_of {
        let Some(node) = nodes.get(id)? else {
            continue;
        };
        let node = decode::<NodeRow>(node.value())?;
        let command = match status {
            NodeStatus::Updating { command, .. } => Some(command.as_str()),
            _ => None,
        };
        let outcome = match command {
            Some(command) => commands
                .get(format!("{id}/{command}").as_str())?
                .map(|g| decode::<CommandRow>(g.value()))
                .transpose()?
                .and_then(|c| c.outcome),
            None => None,
        };
        let (start, end) = command_range(id);
        let mut own_update = false;
        for entry in commands.range(start.as_str()..end.as_str())? {
            let c = decode::<CommandRow>(entry?.1.value())?;
            own_update |= c.live(now)
                && matches!(c.command.op, Operation::Update { .. })
                && Some(c.command.id.as_str()) != command;
        }
        facts.insert(
            id.to_string(),
            Facts {
                jobs: jobs_of(&workloads, id, &node)?,
                outcome,
                // Only the phase of this rollout's command: one before it says nothing of it.
                phase: node
                    .report
                    .as_ref()
                    .and_then(|r| r.update.as_ref())
                    .filter(|u| Some(u.command.as_str()) == command)
                    .map(|u| u.phase),
                own_update,
                stale: !node_current(sessions, id, &node),
                connected: sessions.connected(id),
                ..Facts::of(&node)
            },
        );
    }
    Ok(facts)
}

/// Estimate [`Facts::jobs`] from the larger of the admission ledger's running plus
/// waiting jobs and the listed CI VMs. A VM can outlive its job's ledger entry.
/// Ignore a workload list that fails to decode.
fn jobs_of(
    workloads: &impl ReadableTable<&'static str, &'static [u8]>,
    id: &str,
    node: &NodeRow,
) -> Result<Option<u32>> {
    let listed = (workloads.get(id)?)
        .and_then(|g| decode::<Workloads>(g.value()).ok())
        .map(|w| {
            let ci = |w: &&Workload| w.kind == vk_hub_proto::WorkloadKind::CiJob;
            u32::try_from(w.listed.iter().filter(ci).count()).unwrap_or(u32::MAX)
        });
    Ok(Facts::of(node).jobs.max(listed))
}

/// Release `sha256` as `txn` holds it.
fn release_in(txn: &redb::WriteTransaction, sha256: &str) -> Result<Option<Release>> {
    Ok(txn
        .open_table(RELEASES)?
        .get(sha256)?
        .map(|g| decode::<ReleaseRow>(g.value()))
        .transpose()?
        .map(|row| Release {
            sha256: sha256.to_string(),
            row,
        }))
}

/// The key range of node `id`'s commands.
fn command_range(id: &str) -> (String, String) {
    // `0` is the character after `/`.
    (format!("{id}/"), format!("{id}0"))
}

/// Every node in `txn`, by ID.
fn nodes_in(txn: &redb::ReadTransaction) -> Result<Vec<(String, NodeRow)>> {
    let table = txn.open_table(NODES)?;
    let mut out = Vec::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        // One that does not decode is left out rather than failing the whole listing.
        match decode::<NodeRow>(value.value()) {
            Ok(row) => out.push((key.value().to_string(), row)),
            Err(e) => eprintln!(
                "vk-hub: warning: skipping node {}: {e:#}",
                vk_hub_proto::display_safe(key.value())
            ),
        }
    }
    Ok(out)
}

/// Node `id`'s workloads in `txn`, with their memory readings; `None` until a report listed
/// them.
fn workloads_in(txn: &redb::ReadTransaction, id: &str) -> Result<Option<Workloads>> {
    let workloads = txn.open_table(WORKLOADS)?;
    let Some(listed) = workloads.get(id)? else {
        return Ok(None);
    };
    // One that does not decode is left out rather than failing the whole listing, as
    // [`nodes_in`] leaves out a node's row.
    let warn = |what: &str, e: anyhow::Error| {
        eprintln!(
            "vk-hub: warning: skipping node {}'s {what}: {e:#}",
            vk_hub_proto::display_safe(id)
        );
    };
    let mut workloads: Workloads = match decode(listed.value()) {
        Ok(w) => w,
        Err(e) => {
            warn("workloads", e);
            return Ok(None);
        }
    };
    if let Some(mem) = txn.open_table(WORKLOAD_MEM)?.get(id)? {
        match decode(mem.value()) {
            Ok(mem) => workloads.mem_bytes = mem,
            Err(e) => warn("workload memory readings", e),
        }
    }
    Ok(Some(workloads))
}

/// Every grant in `table`, by address or [`ANYONE`].
fn grants_in(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<BTreeMap<String, Role>> {
    let mut grants = BTreeMap::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        grants.insert(
            key.value().to_string(),
            decode::<AccountRow>(value.value())?.role,
        );
    }
    Ok(grants)
}

/// End the web UI sessions `ends` picks by key and session, in `txn`, audited as `actor`'s,
/// dropping every row that does not decode on the way. Returns how many live ones ended.
fn end_sessions_in(
    txn: &redb::WriteTransaction,
    ends: impl Fn(&str, &UiSession) -> bool,
    actor: &str,
    now: u64,
) -> Result<usize> {
    let mut ended = Vec::new();
    txn.open_table(UI_SESSIONS)?.retain(|key, value| {
        let Ok(row) = decode::<UiSessionRow>(value) else {
            return false;
        };
        let session = UiSession::new(key, row);
        if ends(key, &session) {
            // An expired one goes silently: it had ended already.
            if session.expires_at > now {
                ended.push(session.principal());
            }
            return false;
        }
        true
    })?;
    for principal in &ended {
        let event = if principal == actor {
            format!("{principal} signed out")
        } else {
            format!("{actor} ended {principal}")
        };
        append_audit(txn, None, actor, &event, now)?;
    }
    Ok(ended.len())
}

/// Append an audit row inside `txn`, dropping the oldest past [`AUDIT_MAX`].
fn append_audit(
    txn: &redb::WriteTransaction,
    node: Option<&str>,
    actor: &str,
    event: &str,
    now: u64,
) -> Result<()> {
    let row = AuditRow {
        at: now,
        node: node.map(str::to_string),
        actor: actor.to_string(),
        event: vk_hub_proto::display_safe(event),
    };
    let mut table = txn.open_table(AUDIT)?;
    let mut index = txn.open_table(AUDIT_BY_NODE)?;
    let mut by_who = txn.open_table(audit::AUDIT_BY_WHO)?;
    let seq = table
        .last()?
        .map_or(0, |(k, _)| k.value().saturating_add(1));
    table.insert(seq, encode(&row)?.as_slice())?;
    if let Some(node) = node {
        index.insert((node, seq), ())?;
    }
    by_who.insert((audit::who(actor), seq), ())?;
    let first = table.first()?.map_or(seq, |(k, _)| k.value());
    if seq.saturating_sub(first) >= AUDIT_MAX {
        let cut = first.saturating_add(AUDIT_PRUNE);
        let mut dropped = Vec::new();
        for entry in table.range(first..cut)? {
            let (k, v) = entry?;
            dropped.push((k.value(), decode::<AuditRow>(v.value())?));
        }
        for (seq, row) in dropped {
            table.remove(seq)?;
            if let Some(node) = row.node {
                index.remove((node.as_str(), seq))?;
            }
            by_who.remove((audit::who(&row.actor), seq))?;
        }
    }
    Ok(())
}

/// The audit line for a node now reporting its CI tools `now`, before `before`, changed since
/// it installed them: `None` unless that is new.
fn tools_check_event(
    before: Option<&vk_hub_proto::ToolsInstalled>,
    now: Option<&vk_hub_proto::ToolsInstalled>,
) -> Option<String> {
    use vk_hub_proto::ToolsCheck;
    let now = now?;
    let Some(ToolsCheck::Modified { entries }) = &now.check else {
        return None;
    };
    if before.is_some_and(|b| b.sha256 == now.sha256 && b.check == now.check) {
        return None;
    }
    Some(format!(
        "its CI tools {} ({}) have changed since it installed them ({}): its jobs are not \
         given them",
        now.version,
        short(&now.sha256),
        entries.join(", ")
    ))
}

/// The audit line for node `id` newly reporting the files of its CI tools `tools`, when they
/// differ from those other nodes of `nodes` installed from the same definition.
fn tools_output_event(
    id: &str,
    tools: &vk_hub_proto::ToolsInstalled,
    nodes: &[(String, NodeRow)],
) -> Option<String> {
    let outputs = crate::ops::tools_outputs(nodes);
    let hostname = |n: &str| {
        nodes
            .iter()
            .find(|(id, _)| id == n)
            .map_or_else(|| n.to_string(), |(_, row)| row.hostname.clone())
    };
    let peers = crate::outputs::peers(id, tools, &outputs, hostname)?;
    if peers.differ.is_empty() {
        return None;
    }
    Some(format!(
        "its CI tools {} ({}) hold other files than {} built from the same definition ({})",
        tools.version,
        short(&tools.sha256),
        peers.hosts().join(", "),
        peers.differing().join(", ")
    ))
}

/// Audit changes in state, applied generation, update phase, what the node cannot carry out,
/// and concurrency errors.
fn report_events(previous: Option<&Report>, report: &Report) -> Vec<String> {
    let mut events = Vec::new();
    if previous.is_none_or(|p| p.state != report.state)
        && let Some(state) = report.state
    {
        events.push(format!("state {}", state_name(state)));
    }
    if previous.is_none_or(|p| p.applied_generation() != report.applied_generation())
        && let Some(generation) = report.applied_generation()
    {
        events.push(format!("applied generation {generation}"));
    }
    if previous.is_none_or(|p| p.unsupported != report.unsupported) {
        for note in &report.unsupported {
            events.push(format!("cannot comply: {note}"));
        }
    }
    if let Some(u) = &report.update
        && previous.is_none_or(|p| {
            p.update.as_ref().map(|u| (&u.command, u.phase)) != Some((&u.command, u.phase))
        })
    {
        let mut event = format!(
            "update to vk {} ({}): {}",
            u.version,
            short(&u.sha256),
            update_phase_name(u.phase)
        );
        if let Some(message) = &u.message {
            event.push_str(&format!(": {message}"));
        }
        events.push(event);
    }
    if previous.is_none_or(|p| p.concurrency_error != report.concurrency_error)
        && let Some(error) = &report.concurrency_error
    {
        events.push(format!("cannot set its concurrency: {error}"));
    }
    if let Some(t) = &report.tools
        && previous.is_none_or(|p| {
            p.tools.as_ref().map(|t| (&t.command, t.phase)) != Some((&t.command, t.phase))
        })
    {
        let mut event = format!(
            "tools {} ({}): {}",
            t.version,
            short(&t.sha256),
            tools_phase_name(t.phase)
        );
        if let Some(message) = &t.message {
            event.push_str(&format!(": {message}"));
        }
        events.push(event);
    }
    events
}

pub(crate) fn tools_phase_name(phase: vk_hub_proto::ToolsPhase) -> &'static str {
    use vk_hub_proto::ToolsPhase;
    match phase {
        ToolsPhase::Downloading => "downloading",
        ToolsPhase::Building => "building",
        ToolsPhase::Installing => "installing",
        ToolsPhase::Done => "done",
        ToolsPhase::Failed => "failed",
        ToolsPhase::Other => "unknown",
    }
}

pub(crate) fn state_name(state: NodeState) -> &'static str {
    match state {
        NodeState::Ready => "ready",
        NodeState::Draining => "draining",
        NodeState::Drained => "drained",
        NodeState::Maintenance => "maintenance",
        NodeState::Validating => "validating",
        NodeState::Quarantined => "quarantined",
    }
}

pub(crate) fn update_phase_name(phase: vk_hub_proto::UpdatePhase) -> &'static str {
    use vk_hub_proto::UpdatePhase;
    match phase {
        UpdatePhase::Draining => "draining",
        UpdatePhase::Downloading => "downloading",
        UpdatePhase::Validating => "validating",
        UpdatePhase::Done => "done",
        UpdatePhase::RolledBack => "rolled back",
        UpdatePhase::Failed => "failed",
    }
}

pub(crate) fn operation_name(op: &Operation) -> String {
    match op {
        Operation::Drain => "drain".into(),
        Operation::Undrain => "undrain".into(),
        Operation::Quarantine => "quarantine".into(),
        Operation::Release => "release".into(),
        Operation::Update {
            version, sha256, ..
        } => format!(
            "update to vk {} ({})",
            vk_hub_proto::display_safe(version),
            vk_hub_proto::display_safe(short(sha256))
        ),
        Operation::Reset { images: false } => "reset, images kept".into(),
        Operation::Reset { images: true } => "reset, images included".into(),
        Operation::Tools {
            version, sha256, ..
        } => format!(
            "tools {} ({})",
            vk_hub_proto::display_safe(version),
            vk_hub_proto::display_safe(short(sha256))
        ),
    }
}

/// A sha256's first 12 hex digits, as releases are named in lines people read.
pub(crate) fn short(sha256: &str) -> &str {
    sha256.get(..12).unwrap_or(sha256)
}

pub(crate) fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Accepted => "accepted".into(),
        Outcome::Done => "done".into(),
        Outcome::Failed { message } => format!("failed: {message}"),
        Outcome::Refused { reason } => format!("refused: {reason}"),
        Outcome::Expired => "expired".into(),
    }
}

/// `outcome` with the node's text in it made [`vk_hub_proto::display_safe`].
fn display_safe_outcome(outcome: Outcome) -> Outcome {
    use vk_hub_proto::display_safe as safe;
    match outcome {
        Outcome::Failed { message } => Outcome::Failed {
            message: safe(&message),
        },
        Outcome::Refused { reason } => Outcome::Refused {
            reason: safe(&reason),
        },
        other => other,
    }
}

/// Spend the token hashed to `key` in `txn` if it was issued for `kind`: whether it was still
/// live. Checked again under the write lock, as another enrollment may have spent it since the
/// read; an expired one goes too, while one for the other kind is left for its own.
fn spend_token(txn: &redb::WriteTransaction, key: &str, kind: TokenKind, now: u64) -> Result<bool> {
    let mut tokens = txn.open_table(TOKENS)?;
    let row = tokens
        .get(key)?
        .map(|g| decode::<TokenRow>(g.value()))
        .transpose()?;
    match row {
        Some(row) if row.kind == kind => {
            tokens.remove(key)?;
            Ok(row.expires_at > now)
        }
        _ => Ok(false),
    }
}

/// The URL the token hashed to `key` binds a registry to, if any.
fn token_url(txn: &redb::WriteTransaction, key: &str) -> Result<Option<String>> {
    Ok(txn
        .open_table(TOKENS)?
        .get(key)?
        .map(|g| decode::<TokenRow>(g.value()))
        .transpose()?
        .and_then(|row| row.url))
}

/// A token's key in [`TOKENS`], and a sign-in token's or session secret's in its table.
pub(crate) fn token_key(token: &str) -> String {
    vk_hub_proto::to_hex(&Sha256::digest(token.as_bytes()))
}

/// `inventory` with its text made [`vk_hub_proto::display_safe`] and its identifiers
/// validated. Most lists are cut to [`MAX_INVENTORY_ITEMS`], NICs to
/// [`vk_hub_proto::MAX_NICS`]; tools reports and egress caps have limits of their own.
fn display_safe_inventory(mut inventory: Inventory) -> Inventory {
    use vk_hub_proto::display_safe as safe;
    let clean = |s: &mut String| *s = safe(s);
    let clean_opt = |s: &mut Option<String>| {
        if let Some(v) = s.as_mut() {
            *v = safe(v);
        }
    };
    inventory.hardware.checks.truncate(MAX_INVENTORY_ITEMS);
    inventory
        .hardware
        .memory_nodes
        .truncate(MAX_INVENTORY_ITEMS);
    inventory.storage.truncate(MAX_INVENTORY_ITEMS);
    if let Some(runner) = inventory.runner.as_mut() {
        runner.runners.truncate(MAX_INVENTORY_ITEMS);
    }
    if let Some(nics) = inventory.nics.as_mut() {
        nics.truncate(vk_hub_proto::MAX_NICS);
        for nic in nics {
            clean(&mut nic.name);
        }
    }
    clean(&mut inventory.hostname);
    clean_opt(&mut inventory.hardware.cpu_model);
    clean_opt(&mut inventory.registry);
    clean_opt(&mut inventory.user);
    for check in &mut inventory.hardware.checks {
        clean(&mut check.name);
        clean(&mut check.detail);
    }
    for fs in &mut inventory.storage {
        clean(&mut fs.path);
        clean(&mut fs.device);
    }
    clean(&mut inventory.versions.vk);
    clean_opt(&mut inventory.versions.guest_kernel);
    clean(&mut inventory.versions.config_hash);
    let sha = &mut inventory.versions.vk_sha256;
    if sha
        .as_deref()
        .is_some_and(|s| !vk_hub_proto::valid_sha256(s))
    {
        *sha = None;
    }
    let tools = &mut inventory.versions.tools;
    *tools = tools
        .take()
        .filter(|t| vk_hub_proto::valid_sha256(&t.sha256))
        .map(|mut t| {
            clean(&mut t.version);
            t.tools = t
                .tools
                .into_iter()
                .take(MAX_INVENTORY_ITEMS)
                .map(|(name, version)| (safe(&name), safe(&version)))
                .collect();
            // Names and digests identify what is compared across nodes: one that is not plain
            // is dropped rather than altered.
            t.files = t
                .files
                .into_iter()
                .filter(|(name, file)| {
                    safe(name) == *name
                        && match file {
                            vk_hub_proto::ToolsFile::File { sha256, .. } => {
                                vk_hub_proto::valid_sha256(sha256)
                            }
                            vk_hub_proto::ToolsFile::Link { target } => safe(target) == *target,
                        }
                })
                .take(vk_hub_proto::MAX_TOOLS_FILES)
                .collect();
            if let Some(egress) = t.egress.as_mut() {
                for hosts in [&mut egress.contacted, &mut egress.refused] {
                    hosts.truncate(vk_hub_proto::MAX_TOOLS_EGRESS_HOSTS);
                    hosts.iter_mut().for_each(clean);
                }
            }
            if let Some(vk_hub_proto::ToolsCheck::Modified { entries }) = t.check.as_mut() {
                entries.truncate(vk_hub_proto::MAX_TOOLS_FILES);
                entries.iter_mut().for_each(clean);
            }
            t
        });
    if let Some(runner) = inventory.runner.as_mut() {
        clean(&mut runner.config);
        for name in &mut runner.runners {
            clean(name);
        }
    }
    // Caps that do not check, or whose fingerprint is not theirs, are caps this hub cannot read.
    if let Some(NodeEgressCaps::Listed(caps)) = &inventory.egress_caps {
        let fingerprint = vk_hub_proto::to_hex(&Sha256::digest(caps.canonical()));
        if caps.check().is_err() || caps.fingerprint != fingerprint {
            inventory.egress_caps = Some(NodeEgressCaps::Other);
        }
    }
    inventory
}

/// `report`'s strings made display-safe, its list cut like an inventory's and a tools build's
/// log to its last [`vk_hub_proto::MAX_TOOLS_LOG_LINES`] lines. An update or tools build whose
/// command ID or sha256 is malformed is dropped: both are identifiers, not text.
fn display_safe_report(mut report: Report) -> Report {
    report.unsupported.truncate(MAX_INVENTORY_ITEMS);
    report.update = report
        .update
        .filter(|u| vk_hub_proto::valid_id(&u.command) && vk_hub_proto::valid_sha256(&u.sha256));
    report.tools = report
        .tools
        .filter(|t| vk_hub_proto::valid_id(&t.command) && vk_hub_proto::valid_sha256(&t.sha256));
    let mut update = Vec::new();
    if let Some(u) = report.update.as_mut() {
        update.push(&mut u.version);
        update.extend(u.message.as_mut());
    }
    if let Some(t) = report.tools.as_mut() {
        let n = t
            .log
            .len()
            .saturating_sub(vk_hub_proto::MAX_TOOLS_LOG_LINES);
        t.log.drain(..n);
        update.push(&mut t.version);
        update.extend(t.message.as_mut());
        update.extend(t.log.iter_mut());
    }
    for s in report
        .unsupported
        .iter_mut()
        .chain(report.concurrency_error.as_mut())
        .chain(report.placed.as_mut().and_then(|p| p.runner.as_mut()))
        .chain(update)
    {
        *s = vk_hub_proto::display_safe(s);
    }
    report.settings = report.settings.map(display_safe_settings);
    if let Some(r) = report.release_keys.as_mut() {
        r.keys.truncate(MAX_INVENTORY_ITEMS);
        for k in &mut r.keys {
            *k = vk_hub_proto::display_safe(k);
        }
    }
    report
}

/// `settings` cut to [`MAX_INVENTORY_ITEMS`] keys and refusals, with every key, reason and
/// string in a value made safe to display.
fn display_safe_settings(settings: SettingsReport) -> SettingsReport {
    fn safe(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(s) => *s = vk_hub_proto::display_safe(s),
            serde_json::Value::Array(items) => {
                items.truncate(MAX_INVENTORY_ITEMS);
                items.iter_mut().for_each(safe);
            }
            serde_json::Value::Object(fields) => {
                *fields = std::mem::take(fields)
                    .into_iter()
                    .take(MAX_INVENTORY_ITEMS)
                    .map(|(k, mut v)| {
                        safe(&mut v);
                        (vk_hub_proto::display_safe(&k), v)
                    })
                    .collect();
            }
            _ => {}
        }
    }
    SettingsReport {
        effective: settings
            .effective
            .into_iter()
            .take(MAX_INVENTORY_ITEMS)
            .map(|(key, mut setting)| {
                setting.value.iter_mut().for_each(safe);
                (vk_hub_proto::display_safe(&key), setting)
            })
            .collect(),
        refused: settings
            .refused
            .into_iter()
            .take(MAX_INVENTORY_ITEMS)
            .map(|(key, why)| {
                (
                    vk_hub_proto::display_safe(&key),
                    vk_hub_proto::display_safe(&why),
                )
            })
            .collect(),
    }
}

/// `heartbeat` cut to what an inventory may hold: [`MAX_INVENTORY_ITEMS`] filesystems, and
/// the memory of at most [`vk_hub_proto::MAX_WORKLOADS`] workloads, each keyed by an ID of
/// the shape `vk` gives one — anything else is dropped rather than stored for display — in
/// each of its memory maps. Its usage is bounded by [`bound_usage`].
fn bound_heartbeat(mut heartbeat: Heartbeat) -> Heartbeat {
    heartbeat.storage.truncate(MAX_INVENTORY_ITEMS);
    let bound = |mem: BTreeMap<String, u64>| {
        mem.into_iter()
            .filter(|(id, _)| vk_hub_proto::is_workload_id(id))
            .take(vk_hub_proto::MAX_WORKLOADS)
            .collect()
    };
    heartbeat.workload_mem_bytes = bound(std::mem::take(&mut heartbeat.workload_mem_bytes));
    if let Some(m) = heartbeat.workload_mem_measured.as_mut() {
        m.bytes = bound(std::mem::take(&mut m.bytes));
    }
    if let Some(usage) = heartbeat.usage.as_mut() {
        bound_usage(usage);
    }
    heartbeat
}

/// Keep at most [`vk_hub_proto::MAX_USAGE_DISKS`] disks with a canonical `major:minor` ID and
/// [`vk_hub_proto::MAX_NICS`] NICs in `usage`, and make its boot ID and NIC names
/// display-safe. A device ID or NIC name listed twice, as reported or once display-safe, is
/// dropped altogether: which counters are whose is unknown.
pub(crate) fn bound_usage(usage: &mut vk_hub_proto::Usage) {
    usage.boot_id = vk_hub_proto::display_safe(&usage.boot_id);
    if let Some(disks) = usage.disks.as_mut() {
        disks.retain(|d| is_device_number(&d.device));
        unique(disks, |d| &d.device);
        disks.truncate(vk_hub_proto::MAX_USAGE_DISKS);
        disks.shrink_to_fit();
    }
    if let Some(nics) = usage.nics.as_mut() {
        nics.truncate(vk_hub_proto::MAX_NICS);
        for nic in nics.iter_mut() {
            nic.name = vk_hub_proto::display_safe(&nic.name);
        }
        unique(nics, |n| &n.name);
        nics.shrink_to_fit();
    }
}

/// `items` without those whose `key` another one shares.
fn unique<T>(items: &mut Vec<T>, key: impl Fn(&T) -> &str) {
    let mut seen = std::collections::HashMap::<String, usize>::new();
    for item in items.iter() {
        *seen.entry(key(item).to_string()).or_default() += 1;
    }
    items.retain(|item| seen.get(key(item)) == Some(&1));
}

/// Whether `s` is a device number as a node names a block device: `major:minor`, both plain
/// decimal `u32`s without leading zeros.
fn is_device_number(s: &str) -> bool {
    let number = |n: &str| n.parse::<u32>().is_ok_and(|v| v.to_string() == n);
    s.split_once(':')
        .is_some_and(|(major, minor)| number(major) && number(minor))
}

fn encode<T: Serialize>(row: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(row).context("encoding a row")
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).context("decoding a row")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    /// Each program parses, serializes and is stored by its one name; `vk` is stored absent.
    #[test]
    fn programs_go_by_their_names() {
        for p in Program::ALL {
            assert_eq!(Program::parse(p.name()), Some(p));
            assert_eq!(serde_json::to_value(p).unwrap(), p.name());
            assert_eq!(p.to_string(), p.name());
        }
        assert_eq!(Program::parse("nope"), None);
        assert_eq!(Program::names(), "vk, vk-registry, vk-gitlab or vk-hub");
        assert_eq!(Program::Vk.stored(), None);
        assert_eq!(Program::Registry.stored().as_deref(), Some("vk-registry"));
        assert_eq!(Program::Gitlab.stored().as_deref(), Some("vk-gitlab"));
        assert_eq!(Program::Hub.stored().as_deref(), Some("vk-hub"));
        assert_eq!(
            Program::ALL.map(Program::runners),
            ["nodes", "registries", "relays", "this hub"]
        );
        assert_eq!(
            Program::Vk.next_step("abc"),
            "`vk-hub rollout create --release abc` rolls it out"
        );
    }

    /// Rows written before registries read as they meant then: a node's token, a vk release.
    #[test]
    fn rows_from_before_registries_read_as_nodes_and_vk() {
        let token: TokenRow = decode(br#"{"created_at":1,"expires_at":2}"#).unwrap();
        assert_eq!(token.kind, TokenKind::Node);
        let release: ReleaseRow =
            decode(br#"{"version":"0.88.0","size":1,"added_at":1,"added_by":"uid 0"}"#).unwrap();
        assert_eq!(
            (release.program.as_deref(), release.program()),
            (None, "vk")
        );
    }

    #[test]
    fn a_token_enrolls_exactly_one_node() {
        let db = Db::open_memory().unwrap();
        let (token, expires) = db.create_token(DAY, "uid 0", 1000).unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(expires, 1000 + 86_400);
        let Enrollment::Enrolled { node_id } =
            db.enroll(&token, "aa", "ci-1", "peer p", 1001).unwrap()
        else {
            panic!("expected an enrollment");
        };
        assert!(vk_hub_proto::valid_id(&node_id));
        assert_eq!(
            db.enroll(&token, "bb", "ci-2", "peer p", 1002).unwrap(),
            Enrollment::BadToken
        );
        let row = db.node(&node_id).unwrap().unwrap();
        assert_eq!(
            (row.public_key.as_str(), row.hostname.as_str()),
            ("aa", "ci-1")
        );
        assert_eq!(db.nodes().unwrap().len(), 1);
    }

    #[test]
    fn an_expired_or_unknown_token_enrolls_nothing() {
        let db = Db::open_memory().unwrap();
        let (token, expires) = db
            .create_token(Duration::from_secs(60), "uid 0", 1000)
            .unwrap();
        assert_eq!(
            db.enroll(&token, "aa", "h", "peer p", expires).unwrap(),
            Enrollment::BadToken
        );
        assert_eq!(
            db.enroll("vkh_nope", "aa", "h", "peer p", 1000).unwrap(),
            Enrollment::BadToken
        );
        assert!(db.nodes().unwrap().is_empty());
    }

    #[test]
    fn a_pinned_key_enrolls_again_as_its_node_and_a_removed_one_anew() {
        let db = Db::open_memory().unwrap();
        let (t1, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let (t2, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let (t3, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&t1, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        assert_eq!(
            db.enroll(&t2, "aa", "h", "peer p", 1).unwrap(),
            Enrollment::Reenrolled {
                node_id: node_id.clone()
            }
        );
        // The second token is spent by it all the same.
        assert_eq!(
            db.enroll(&t2, "bb", "h", "peer p", 1).unwrap(),
            Enrollment::BadToken
        );
        assert_eq!(db.nodes().unwrap().len(), 1);
        assert!(db.remove_node(&node_id, "uid 0", 2).unwrap());
        assert!(!db.remove_node(&node_id, "uid 0", 2).unwrap());
        let Enrollment::Enrolled { node_id: again } =
            db.enroll(&t3, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected a new enrollment");
        };
        assert_ne!(again, node_id);
    }

    #[test]
    fn audit_lines_are_written_together() {
        let db = Db::open_memory().unwrap();
        let events = [
            (Some("n1".to_string()), "hub".to_string(), "a".to_string()),
            (None, "hub".to_string(), "b".to_string()),
        ];
        db.audit_all(&events, 5).unwrap();
        let node: Vec<String> = db
            .audits(Some("n1"), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(node, ["a"]);
        let all = db.audit_search(&AuditFilter::default(), None, 10).unwrap();
        assert_eq!(all.rows.len(), 2);
    }

    #[test]
    fn tokens_enrollments_and_removals_are_audited() {
        let db = Db::open_memory().unwrap();
        let (t1, _) = db.create_token(DAY, "uid 7", 0).unwrap();
        let (t2, _) = db.create_token(DAY, "uid 7", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db
            .enroll(&t1, "aa", "ci-1", "peer 10.0.0.1:4000", 1)
            .unwrap()
        else {
            panic!("expected an enrollment");
        };
        db.enroll(&t2, "aa", "ci-1", "peer 10.0.0.1:4001", 2)
            .unwrap();
        assert!(db.remove_node(&node_id, "uid 7", 3).unwrap());
        let events = |node: Option<&str>| -> Vec<(String, String)> {
            db.audits(node, 10)
                .unwrap()
                .into_iter()
                .map(|r| (r.actor, r.event))
                .collect()
        };
        assert_eq!(
            events(Some(&node_id)),
            [
                (
                    "peer 10.0.0.1:4000".to_string(),
                    format!("node {node_id} enrolled as ci-1")
                ),
                (
                    "peer 10.0.0.1:4001".to_string(),
                    format!("node {node_id} enrolled again with its pinned key")
                ),
                ("uid 7".to_string(), format!("uid 7 removed node {node_id}")),
            ]
        );
        let all = events(None);
        assert_eq!(all.len(), 5, "{all:?}");
        assert_eq!(
            all[0],
            (
                "uid 7".to_string(),
                "uid 7 issued an enrollment token valid for 86400s".to_string()
            )
        );
    }

    #[test]
    fn an_inventory_is_bounded_and_an_empty_hostname_keeps_the_enrolled_one() {
        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } =
            db.enroll(&token, "aa", "ci-1", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let many = MAX_INVENTORY_ITEMS + 10;
        let filesystem = vk_hub_proto::Filesystem {
            role: vk_hub_proto::StorageRole::Jobs,
            path: "/srv".into(),
            device: "8:1".into(),
            size_bytes: 1,
            tmpfs: false,
            speed: None,
        };
        let inventory = Inventory {
            hostname: "\u{1b}".into(),
            hardware: vk_hub_proto::Hardware {
                checks: vec![vk_hub_proto::Check::default(); many],
                memory_nodes: vec![vk_hub_proto::MemoryNode::default(); many],
                ..Default::default()
            },
            storage: vec![filesystem; many],
            runner: Some(vk_hub_proto::Runner {
                runners: vec!["r".into(); many],
                ..Default::default()
            }),
            nics: Some(vec![
                vk_hub_proto::Nic {
                    name: "eno\u{1b}1".into(),
                    speed_mbps: None,
                };
                many
            ]),
            ..Inventory::default()
        };
        db.record_inventory(&node_id, inventory, true, 2).unwrap();
        let row = db.node(&node_id).unwrap().unwrap();
        assert_eq!(row.hostname, "ci-1");
        let kept = row.inventory.unwrap();
        assert_eq!(kept.hostname, "");
        assert_eq!(kept.hardware.checks.len(), MAX_INVENTORY_ITEMS);
        assert_eq!(kept.hardware.memory_nodes.len(), MAX_INVENTORY_ITEMS);
        assert_eq!(kept.storage.len(), MAX_INVENTORY_ITEMS);
        assert_eq!(kept.runner.unwrap().runners.len(), MAX_INVENTORY_ITEMS);
        let nics = kept.nics.unwrap();
        assert_eq!(nics.len(), vk_hub_proto::MAX_NICS);
        assert!(nics.iter().all(|n| n.name == "eno1"));

        // Caps are kept as the node fingerprinted them, or read as unknown.
        let caps = vk_hub_proto::egress::EgressCaps::normalized(
            vk_hub_proto::egress::HubPhase::Allow {
                names: vec!["crates.io".into()],
                ips: vec![],
            },
            false,
            vk_hub_proto::egress::HubPhase::Unrestricted,
        )
        .unwrap();
        let fingerprint = vk_hub_proto::to_hex(&Sha256::digest(caps.canonical()));
        for (fingerprint, kept) in [(fingerprint, true), ("ab".repeat(32), false)] {
            let caps = NodeEgressCaps::Listed(vk_hub_proto::egress::EgressCaps {
                fingerprint,
                ..caps.clone()
            });
            let inventory = Inventory {
                egress_caps: Some(caps.clone()),
                ..Inventory::default()
            };
            db.record_inventory(&node_id, inventory, true, 3).unwrap();
            let row = db.node(&node_id).unwrap().unwrap();
            let want = if kept { caps } else { NodeEgressCaps::Other };
            assert_eq!(row.inventory.unwrap().egress_caps, Some(want));
        }
    }

    #[test]
    fn a_heartbeat_is_bounded_to_workload_ids_and_filesystems() {
        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let usage = vk_hub_proto::FsUsage {
            role: vk_hub_proto::StorageRole::Jobs,
            free_bytes: 1,
            free_inodes: 1,
            inodes: 1,
        };
        let mut mem: std::collections::BTreeMap<String, u64> = (0..vk_hub_proto::MAX_WORKLOADS
            + 10)
            .map(|i| (format!("{i:016x}"), 1))
            .collect();
        for bad in ["0123456789ABCDEF", "\u{1b}[2J", "0123", &"ab".repeat(16)] {
            mem.insert(bad.to_string(), 1);
        }
        let heartbeat = Heartbeat {
            storage: vec![usage; MAX_INVENTORY_ITEMS + 10],
            workload_mem_bytes: mem,
            ..Heartbeat::default()
        };
        // Memory readings are shown with a listed workload.
        let listed = Report {
            workloads: Some(Vec::new()),
            ..Report::default()
        };
        db.record_report(&node_id, listed, 2).unwrap();
        db.record_heartbeat(&node_id, heartbeat, 2).unwrap();
        let kept = db.node(&node_id).unwrap().unwrap().heartbeat.unwrap();
        assert_eq!(kept.storage.len(), MAX_INVENTORY_ITEMS);
        let mem = db.workloads(&node_id).unwrap().unwrap().mem_bytes;
        assert_eq!(mem.len(), vk_hub_proto::MAX_WORKLOADS);
        assert!(mem.keys().all(|id| vk_hub_proto::is_workload_id(id)));
    }

    #[test]
    fn a_heartbeats_usage_is_bounded_and_not_stored() {
        let disk = |device: &str| vk_hub_proto::DiskCounters {
            device: device.into(),
            ..Default::default()
        };
        let many = vk_hub_proto::MAX_USAGE_DISKS + 5;
        // Two disks under one ID: which counters are whose is unknown.
        let mut disks = vec![disk("8:1"), disk("8:1")];
        disks.extend((2..2 + many).map(|i| disk(&format!("8:{i}"))));
        for bad in [
            "8",
            "8:",
            ":1",
            "+8:1",
            "8:1:2",
            "8:x",
            "\u{1b}8:1",
            "99999999999:1",
            "08:1",
        ] {
            disks.insert(0, disk(bad));
        }
        let nic = |name: &str| vk_hub_proto::NicCounters {
            name: name.into(),
            ..Default::default()
        };
        // Two NICs one name once display-safe.
        let mut nics = vec![nic("eth0"), nic("eth\u{1b}0")];
        nics.extend((0..vk_hub_proto::MAX_NICS + 5).map(|i| nic(&format!("eno\u{1b}[2J{i}"))));
        let heartbeat = Heartbeat {
            usage: Some(vk_hub_proto::Usage {
                boot_id: "b\u{202e}oot".into(),
                boottime_ms: 1,
                disks: Some(disks),
                nics: Some(nics),
                ..Default::default()
            }),
            ..Heartbeat::default()
        };
        let usage = bound_heartbeat(heartbeat.clone()).usage.unwrap();
        assert_eq!(usage.boot_id, "boot");
        let disks = usage.disks.unwrap();
        let devices: Vec<String> = disks.iter().map(|d| d.device.clone()).collect();
        let want: Vec<String> = (2..2 + vk_hub_proto::MAX_USAGE_DISKS)
            .map(|i| format!("8:{i}"))
            .collect();
        assert_eq!(devices, want);
        assert_eq!(disks.capacity(), disks.len());
        let names: Vec<&str> = usage
            .nics
            .iter()
            .flatten()
            .map(|n| n.name.as_str())
            .collect();
        let want: Vec<String> = (0..vk_hub_proto::MAX_NICS - 2)
            .map(|i| format!("eno[2J{i}"))
            .collect();
        assert_eq!(names, want);

        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        db.record_heartbeat(&node_id, heartbeat, 2).unwrap();
        let kept = db.node(&node_id).unwrap().unwrap().heartbeat.unwrap();
        assert_eq!(kept.usage, None);
    }

    #[test]
    fn an_inventory_is_stored_and_an_unchanged_one_only_refreshes_last_seen() {
        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let inventory = Inventory {
            hostname: "ci-1".into(),
            ..Inventory::default()
        };
        // Renamed from its enrollment's hostname once.
        assert!(
            db.record_inventory(&node_id, inventory.clone(), true, 2)
                .unwrap()
        );
        assert!(
            !db.record_inventory(&node_id, inventory.clone(), true, 3)
                .unwrap()
        );
        let row = db.node(&node_id).unwrap().unwrap();
        assert_eq!(row.last_seen, Some(3));
        assert_eq!(row.inventory.as_ref(), Some(&inventory));
        // Not durable, and stored all the same.
        let changed = Inventory {
            hostname: "ci-2".into(),
            ..inventory
        };
        assert!(
            db.record_inventory(&node_id, changed.clone(), false, 4)
                .unwrap()
        );
        let row = db.node(&node_id).unwrap().unwrap();
        assert_eq!((row.last_seen, row.inventory), (Some(4), Some(changed)));
        assert_eq!(row.hostname, "ci-2");
    }

    #[test]
    fn a_node_row_that_does_not_decode_is_left_out_of_the_listing() {
        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        db.enroll(&token, "aa", "h", "peer p", 1).unwrap();
        let txn = db.db.begin_write().unwrap();
        txn.open_table(NODES)
            .unwrap()
            .insert("corrupt", b"not json".as_slice())
            .unwrap();
        txn.commit().unwrap();
        let nodes = db.nodes().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_ne!(nodes[0].0, "corrupt");
    }

    #[test]
    fn a_heartbeat_a_minute_is_durable() {
        let db = Db::open_memory().unwrap();
        assert!(db.heartbeat_syncs(1000));
        assert!(!db.heartbeat_syncs(1000 + HEARTBEAT_SYNC_SECS - 1));
        assert!(db.heartbeat_syncs(1000 + HEARTBEAT_SYNC_SECS));
        assert!(!db.heartbeat_syncs(1000 + HEARTBEAT_SYNC_SECS));
    }

    #[test]
    fn token_lifetimes_are_bounded_and_expired_tokens_are_swept() {
        let db = Db::open_memory().unwrap();
        assert!(db.create_token(Duration::ZERO, "uid 0", 0).is_err());
        assert!(db.create_token(MAX_TOKEN_TTL + DAY, "uid 0", 0).is_err());
        db.create_token(Duration::from_secs(10), "uid 0", 0)
            .unwrap();
        db.create_token(DAY, "uid 0", 20).unwrap();
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(TOKENS).unwrap();
        assert_eq!(redb::ReadableTableMetadata::len(&table).unwrap(), 1);
    }

    #[test]
    fn a_session_inventory_and_heartbeat_are_recorded() {
        let db = Db::open_memory().unwrap();
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        let address = Some("192.0.2.7".parse().unwrap());
        assert!(
            db.record_session(&node_id, "inc", 2, address, 2, || true)
                .unwrap()
        );
        assert!(
            !db.record_session(&node_id, "old", 1, None, 2, || false)
                .unwrap()
        );
        assert_eq!(db.node(&node_id).unwrap().unwrap().address, address);
        let inventory = Inventory {
            hostname: "renamed\u{1b}[2J".into(),
            versions: vk_hub_proto::Versions {
                vk: "0.80\u{202e}.0".into(),
                vk_sha256: Some("ab\u{1b}[2J".into()),
                ..Default::default()
            },
            ..Inventory::default()
        };
        db.record_inventory(&node_id, inventory, true, 3).unwrap();
        db.record_heartbeat(&node_id, Heartbeat::default(), 4)
            .unwrap();
        let row = db.node(&node_id).unwrap().unwrap();
        assert_eq!(row.incarnation.as_deref(), Some("inc"));
        assert_eq!(row.protocol, Some(2));
        assert_eq!(row.hostname, "renamed[2J");
        let versions = &row.inventory.as_ref().unwrap().versions;
        assert_eq!(versions.vk, "0.80.0");
        assert_eq!(versions.vk_sha256, None);
        assert_eq!((row.heartbeat_at, row.last_seen), (Some(4), Some(4)));
        assert!(row.inventory.is_some() && row.heartbeat.is_some());
        assert!(
            db.record_heartbeat("0".repeat(32).as_str(), Heartbeat::default(), 5)
                .is_err()
        );
    }

    /// A node's workloads are its report's latest, cut to the cap with every string made
    /// display-safe, kept apart from its row with a count on it; their memory readings are a
    /// bounded lookup; and neither is audited.
    #[test]
    fn workloads_are_stored_latest_only_bounded_and_display_safe() {
        use vk_hub_proto::{MAX_WORKLOADS, WorkloadKind};
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        assert_eq!(db.workloads(&id).unwrap(), None);
        let hostile = "a\u{1b}[2J\u{202e}<b>";
        let workload = |i: usize| Workload {
            id: format!("{i:016x}"),
            kind: WorkloadKind::CiJob,
            state_dir: hostile.into(),
            label: Some(hostile.into()),
            project: Some(hostile.into()),
            job_name: Some(hostile.into()),
            job_id: Some(hostile.into()),
            workspace: Some(hostile.into()),
            environment: Some(hostile.into()),
            pid: Some(1),
            cpus: Some(2),
            mem_reserved_mib: Some(1024),
            started_at: Some(5),
            ssh_alias: Some(hostile.into()),
            guest_workspace: Some(hostile.into()),
            job_url: Some(format!("https://gitlab.example.com/{hostile}")),
            name: None,
        };
        let report = |n: usize, omitted| Report {
            workloads: Some((0..n).map(workload).collect()),
            workloads_omitted: omitted,
            ..Report::default()
        };
        db.record_report(&id, report(MAX_WORKLOADS + 5, 7), 2)
            .unwrap();
        let row = db.node(&id).unwrap().unwrap();
        // The row keeps the count, those cut counted as left out.
        assert_eq!(row.workloads, Some(MAX_WORKLOADS as u32 + 12));
        let stored = db.workloads(&id).unwrap().unwrap();
        assert_eq!((stored.listed.len(), stored.omitted), (MAX_WORKLOADS, 12));
        let w = &stored.listed[0];
        for s in [
            &w.state_dir,
            w.label.as_ref().unwrap(),
            w.project.as_ref().unwrap(),
            w.job_name.as_ref().unwrap(),
            w.job_id.as_ref().unwrap(),
            w.workspace.as_ref().unwrap(),
            w.environment.as_ref().unwrap(),
        ] {
            assert_eq!(s, "a[2J<b>");
        }
        // What a link is built of is dropped rather than altered.
        assert_eq!(
            (&w.ssh_alias, &w.guest_workspace, &w.job_url),
            (&None, &None, &None)
        );
        // The next report replaces the list; a node stopping its VMs empties it; a report
        // that has not looked yet leaves the last one.
        db.record_report(&id, report(0, 0), 3).unwrap();
        db.record_report(&id, Report::default(), 4).unwrap();
        assert_eq!(db.node(&id).unwrap().unwrap().workloads, Some(0));
        assert_eq!(db.workloads(&id).unwrap().unwrap().listed, Vec::new());
        // Past the bytes a node may list, the rest are counted as left out.
        let long = || Some("x".repeat(vk_hub_proto::MAX_DISPLAY));
        let big = |i: usize| Workload {
            label: long(),
            project: long(),
            job_name: long(),
            job_id: long(),
            workspace: long(),
            environment: long(),
            ssh_alias: long(),
            guest_workspace: long(),
            job_url: long(),
            ..workload(i)
        };
        let n = MAX_WORKLOADS;
        db.record_report(
            &id,
            Report {
                workloads: Some((0..n).map(big).collect()),
                workloads_omitted: 1,
                ..Report::default()
            },
            4,
        )
        .unwrap();
        let stored = db.workloads(&id).unwrap().unwrap();
        assert!(stored.listed.len() < n);
        assert_eq!(stored.listed.len() as u32 + stored.omitted, n as u32 + 1);
        assert!(
            serde_json::to_vec(&stored.listed).unwrap().len() <= vk_hub_proto::MAX_WORKLOADS_BYTES
        );
        assert!(
            db.audits(Some(&id), 100)
                .unwrap()
                .iter()
                .all(|a| !a.event.contains("a[2J")),
        );

        let mut mem: BTreeMap<String, u64> = (0..MAX_WORKLOADS + 5)
            .map(|i| (format!("{i:016x}"), 1))
            .collect();
        mem.insert("x".repeat(1000), 1);
        db.record_heartbeat(
            &id,
            Heartbeat {
                workload_mem_bytes: mem.clone(),
                workload_mem_measured: Some(vk_hub_proto::MemMeasured {
                    every_secs: 30,
                    bytes: mem.clone(),
                }),
                ..Heartbeat::default()
            },
            4,
        )
        .unwrap();
        let kept = db.workloads(&id).unwrap().unwrap().mem_bytes;
        assert_eq!(kept.len(), MAX_WORKLOADS);
        assert!(kept.keys().all(|k| k.len() == 16));
        let measured = bound_heartbeat(Heartbeat {
            workload_mem_measured: Some(vk_hub_proto::MemMeasured {
                every_secs: 30,
                bytes: mem,
            }),
            ..Heartbeat::default()
        });
        assert_eq!(measured.workload_mem_measured.unwrap().bytes, kept);
        // Not on the row, which every heartbeat rewrites.
        let row = db.node(&id).unwrap().unwrap().heartbeat.unwrap();
        assert!(row.workload_mem_bytes.is_empty() && row.workload_mem_measured.is_none());
        // A removed node takes its workloads with it.
        assert!(db.remove_node(&id, "uid 0", 5).unwrap());
        assert_eq!(db.workloads(&id).unwrap(), None);
    }

    /// An update's progress with `junk` in each of its free-text strings.
    fn update(junk: &str) -> vk_hub_proto::UpdateProgress {
        vk_hub_proto::UpdateProgress {
            command: "c".repeat(32),
            version: format!("v{junk}"),
            sha256: "ab".repeat(vk_hub_proto::SHA256_LEN),
            phase: vk_hub_proto::UpdatePhase::RolledBack,
            message: Some(format!("m{junk}")),
        }
    }

    /// A report's steering is stored on the row display-safe, its workloads apart; one that
    /// has not listed workloads yet still replaces it.
    #[test]
    fn a_report_s_steering_is_stored_on_the_row() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let report = Report {
            workloads: Some(Vec::new()),
            workloads_omitted: 2,
            state: Some(vk_hub_proto::NodeState::Draining),
            unsupported: vec!["no\u{1b}[2J".into()],
            concurrency_error: Some("bad\u{202e}".into()),
            update: Some(update("\u{202e}")),
            ..Report::default()
        };
        db.record_report(&id, report, 2).unwrap();
        let row = db.node(&id).unwrap().unwrap();
        assert_eq!(
            row.report,
            Some(Report {
                state: Some(vk_hub_proto::NodeState::Draining),
                unsupported: vec!["no[2J".into()],
                concurrency_error: Some("bad".into()),
                update: Some(update("")),
                ..Report::default()
            })
        );
        assert_eq!(row.workloads, Some(2));
        for bad in [
            vk_hub_proto::UpdateProgress {
                command: "c\u{202e}".into(),
                ..update("")
            },
            vk_hub_proto::UpdateProgress {
                sha256: "../x".into(),
                ..update("")
            },
        ] {
            let report = Report {
                update: Some(bad),
                ..Report::default()
            };
            db.record_report(&id, report, 3).unwrap();
            let row = db.node(&id).unwrap().unwrap();
            assert_eq!(row.report.unwrap().update, None);
        }
        db.record_report(&id, Report::default(), 3).unwrap();
        let row = db.node(&id).unwrap().unwrap();
        assert_eq!(row.report, Some(Report::default()));
        assert_eq!(row.workloads, Some(2));
    }

    /// Each phase of an update a node reports is audited once, as it reaches it.
    #[test]
    fn update_phases_are_audited_as_they_change() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let report = |phase, message: Option<&str>| Report {
            update: Some(vk_hub_proto::UpdateProgress {
                command: "c1".repeat(16),
                version: "0.85.0".into(),
                sha256: "ab".repeat(32),
                phase,
                message: message.map(str::to_string),
            }),
            ..Report::default()
        };
        use vk_hub_proto::UpdatePhase::{Draining, RolledBack};
        db.record_report(&id, report(Draining, None), 2).unwrap();
        db.record_report(&id, report(Draining, None), 3).unwrap();
        db.record_report(&id, report(RolledBack, Some("validation failed")), 4)
            .unwrap();
        let events: Vec<String> = db
            .audits(Some(&id), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .filter(|e| e.starts_with("update"))
            .collect();
        assert_eq!(
            events,
            [
                "update to vk 0.85.0 (abababababab): draining",
                "update to vk 0.85.0 (abababababab): rolled back: validation failed"
            ]
        );
    }

    /// A tools build's phases are audited as they change, one from a later `vk` as unknown;
    /// its log is kept to its last lines, each cut to what the hub keeps of a line.
    #[test]
    fn tools_phases_are_audited_and_the_log_kept_to_its_end() {
        use vk_hub_proto::{MAX_TOOLS_LOG_LINE, MAX_TOOLS_LOG_LINES, ToolsPhase};
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let report = |phase, log: Vec<String>| Report {
            tools: Some(vk_hub_proto::ToolsProgress {
                command: "c1".repeat(16),
                version: "2026.10".into(),
                sha256: "ab".repeat(32),
                phase,
                message: None,
                log,
            }),
            ..Report::default()
        };
        db.record_report(&id, report(ToolsPhase::Building, Vec::new()), 2)
            .unwrap();
        db.record_report(&id, report(ToolsPhase::Other, Vec::new()), 3)
            .unwrap();
        let mut log: Vec<String> = (0..MAX_TOOLS_LOG_LINES + 5)
            .map(|i| format!("line {i}"))
            .collect();
        log.push("x".repeat(2 * MAX_TOOLS_LOG_LINE));
        db.record_report(&id, report(ToolsPhase::Failed, log), 4)
            .unwrap();
        let events: Vec<String> = db
            .audits(Some(&id), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .filter(|e| e.starts_with("tools"))
            .collect();
        assert_eq!(
            events,
            [
                "tools 2026.10 (abababababab): building",
                "tools 2026.10 (abababababab): unknown",
                "tools 2026.10 (abababababab): failed",
            ]
        );
        let kept = db
            .node(&id)
            .unwrap()
            .unwrap()
            .report
            .unwrap()
            .tools
            .unwrap()
            .log;
        assert_eq!(kept.len(), MAX_TOOLS_LOG_LINES);
        assert_eq!(kept[0], "line 6");
        assert_eq!(kept[MAX_TOOLS_LOG_LINES - 2], "line 44");
        assert_eq!(
            kept[MAX_TOOLS_LOG_LINES - 1],
            "x".repeat(MAX_TOOLS_LOG_LINE)
        );
    }

    /// Use the higher available count, or unknown if both are missing.
    /// Exclude dev and run VMs from the workload count.
    #[test]
    fn a_node_s_jobs_are_its_ledger_s_or_its_ci_vms() {
        use vk_hub_proto::WorkloadKind::{CiJob, Dev, Run};
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let jobs = |ledger: Option<(u32, u32)>| {
            let node = NodeRow {
                heartbeat: ledger.map(|(running, waiting)| Heartbeat {
                    admission: Some(vk_hub_proto::Admission {
                        running,
                        waiting,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..NodeRow::default()
            };
            let txn = db.db.begin_read().unwrap();
            jobs_of(&txn.open_table(WORKLOADS).unwrap(), &id, &node).unwrap()
        };
        assert_eq!(jobs(None), None);
        assert_eq!(jobs(Some((2, 1))), Some(3));
        let listed = [CiJob, CiJob, Dev, Run].into_iter().enumerate();
        let listed = listed.map(|(i, kind)| {
            serde_json::from_value(serde_json::json!({
                "id": format!("{i:016x}"), "kind": kind, "state_dir": "/s",
            }))
            .unwrap()
        });
        let report = Report {
            workloads: Some(listed.collect()),
            ..Report::default()
        };
        db.record_report(&id, report, 2).unwrap();
        assert_eq!(jobs(None), Some(2));
        assert_eq!(jobs(Some((0, 0))), Some(2));
        assert_eq!(jobs(Some((2, 1))), Some(3));
    }

    /// A stored list or set of memory readings that does not decode does not fail a listing,
    /// nor the heartbeat that replaces the readings.
    #[test]
    fn undecodable_workloads_are_skipped_and_replaced() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let listed = Report {
            workloads: Some(Vec::new()),
            ..Report::default()
        };
        db.record_report(&id, listed.clone(), 2).unwrap();
        let garble = |table: TableDefinition<&str, &[u8]>| {
            let txn = db.db.begin_write().unwrap();
            txn.open_table(table)
                .unwrap()
                .insert(id.as_str(), b"{not json".as_slice())
                .unwrap();
            txn.commit().unwrap();
        };
        garble(WORKLOAD_MEM);
        assert_eq!(
            db.workloads(&id).unwrap().unwrap().mem_bytes,
            BTreeMap::new()
        );
        let mem = BTreeMap::from([("ab".repeat(8), 5)]);
        db.record_heartbeat(
            &id,
            Heartbeat {
                workload_mem_bytes: mem.clone(),
                ..Heartbeat::default()
            },
            3,
        )
        .unwrap();
        assert_eq!(db.workloads(&id).unwrap().unwrap().mem_bytes, mem);
        garble(WORKLOADS);
        assert_eq!(db.workloads(&id).unwrap(), None);
        let all = db.nodes_with_workloads(Ok).unwrap();
        assert_eq!((all.len(), &all[0].2), (1, &None));
        // The next report replaces it.
        db.record_report(&id, listed, 4).unwrap();
        assert!(db.workloads(&id).unwrap().is_some());
    }

    fn enrolled(db: &Db) -> String {
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id } = db.enroll(&token, "aa", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        node_id
    }

    #[test]
    fn a_node_s_pools_are_named_deduplicated_and_capped() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let pools = |n: usize| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let err = db
            .set_pools(&id, &pools(MAX_NODE_POOLS + 1), "u", 1)
            .unwrap_err();
        assert!(err.to_string().contains("at most 256 pools"), "{err:#}");
        // Repeated ones count once.
        let mut at_most = pools(MAX_NODE_POOLS);
        at_most.push("p0".into());
        assert!(db.set_pools(&id, &at_most, "u", 1).unwrap());
        assert_eq!(db.node(&id).unwrap().unwrap().pools.len(), MAX_NODE_POOLS);
        let err = db.set_pools(&id, &["a b".into()], "u", 1).unwrap_err();
        assert!(err.to_string().contains("is not a pool's name"), "{err:#}");
        let err = db
            .set_pools(&id, std::slice::from_ref(&id), "u", 1)
            .unwrap_err();
        assert!(err.to_string().contains("is a node ID"), "{err:#}");
    }

    #[test]
    fn a_desired_change_takes_the_next_generation_and_no_change_takes_none() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let set = |ceiling| {
            db.set_desired(
                &id,
                DesiredChange::Ceiling(ceiling),
                "uid 0",
                "set a ceiling",
                5,
            )
            .unwrap()
        };
        let d = set(Some(4)).unwrap();
        assert_eq!((d.generation, d.ceiling), (1, Some(4)));
        assert!(set(Some(4)).is_none());
        let d = db
            .set_desired(
                &id,
                DesiredChange::Acquisition(Acquisition::Stop),
                "uid 0",
                "stopped acquisition",
                5,
            )
            .unwrap()
            .unwrap();
        assert_eq!((d.generation, d.ceiling), (2, Some(4)));
        assert_eq!(db.node(&id).unwrap().unwrap().desired, Some(d));
        let events: Vec<String> = db
            .audits(Some(&id), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(
            events[1..],
            [
                "uid 0 set a ceiling (generation 1)",
                "uid 0 stopped acquisition (generation 2)"
            ]
        );
        let err = db
            .set_desired(
                &"0".repeat(32),
                DesiredChange::Ceiling(None),
                "uid 0",
                "changed",
                5,
            )
            .unwrap_err();
        assert!(err.is::<NotEnrolled>(), "{err:#}");
    }

    #[test]
    fn a_command_is_pending_until_it_has_a_final_outcome() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let other = {
            let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
            let Enrollment::Enrolled { node_id } =
                db.enroll(&token, "bb", "h", "peer p", 1).unwrap()
            else {
                panic!("expected an enrollment");
            };
            node_id
        };
        let drain = db
            .issue_command(&id, Operation::Drain, DAY, "uid 0", 10)
            .unwrap();
        db.issue_command(&other, Operation::Quarantine, DAY, "uid 0", 10)
            .unwrap();
        assert_eq!(
            db.pending_commands(&id, 11).unwrap(),
            std::slice::from_ref(&drain)
        );
        let ack = |outcome| CommandAck {
            id: drain.id.clone(),
            outcome,
        };
        assert!(db.record_ack(&id, &ack(Outcome::Accepted), 12).unwrap());
        // Under way is still pending; recording the same outcome again is no news.
        assert_eq!(db.pending_commands(&id, 13).unwrap().len(), 1);
        assert!(!db.record_ack(&id, &ack(Outcome::Accepted), 13).unwrap());
        assert!(db.record_ack(&id, &ack(Outcome::Done), 14).unwrap());
        assert!(db.pending_commands(&id, 15).unwrap().is_empty());
        // A late `accepted` does not reopen it, nor another outcome replace the final one.
        assert!(!db.record_ack(&id, &ack(Outcome::Accepted), 16).unwrap());
        assert!(!db.record_ack(&id, &ack(Outcome::Expired), 16).unwrap());
        // Nor is another node's command settled by this one's ack.
        let theirs = db.node_commands(&other).unwrap().remove(0).command;
        let stray = CommandAck {
            id: theirs.id,
            outcome: Outcome::Done,
        };
        assert!(!db.record_ack(&id, &stray, 16).unwrap());
        let row = db.node_commands(&id).unwrap().remove(0);
        assert_eq!(row.outcome, Some(Outcome::Done));
        let events: Vec<String> = db
            .audits(Some(&id), 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(events.len(), 4, "{events:?}");
        assert_eq!(
            events[1],
            format!("uid 0 issued drain (command {})", drain.id)
        );
        assert_eq!(events[3], format!("command {} (drain): done", drain.id));
        // An unanswered command past its expiry is not resent.
        db.issue_command(&id, Operation::Release, Duration::from_secs(5), "uid 0", 20)
            .unwrap();
        assert!(db.pending_commands(&id, 30).unwrap().is_empty());
        assert_eq!(db.node_commands(&other).unwrap().len(), 1);
        let err = db
            .issue_command(&"0".repeat(32), Operation::Drain, DAY, "uid 0", 1)
            .unwrap_err();
        assert!(err.is::<NotEnrolled>(), "{err:#}");
    }

    /// A node's failure message is stored and audited made display-safe.
    #[test]
    fn a_failure_message_is_stored_display_safe() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let drain = db
            .issue_command(&id, Operation::Drain, DAY, "uid 0", 10)
            .unwrap();
        let message = format!(
            "disk\u{202e}full\n{}",
            "x".repeat(2 * vk_hub_proto::MAX_DISPLAY)
        );
        let ack = CommandAck {
            id: drain.id.clone(),
            outcome: Outcome::Failed { message },
        };
        assert!(db.record_ack(&id, &ack, 11).unwrap());
        // A second failure does not replace the first.
        assert!(!db.record_ack(&id, &ack, 12).unwrap());
        let Some(Outcome::Failed { message }) = db.node_commands(&id).unwrap().remove(0).outcome
        else {
            panic!("expected a failure");
        };
        assert!(message.starts_with("diskfullx"), "{message:?}");
        assert_eq!(message.chars().count(), vk_hub_proto::MAX_DISPLAY);
        let event = db.audits(Some(&id), 1).unwrap().remove(0).event;
        let head = format!("command {} (drain): failed: diskfullx", drain.id);
        assert!(event.starts_with(&head), "{event:?}");
    }

    /// A node whose latest session ran version 1 is refused steering; one that has not
    /// connected yet is not.
    #[test]
    fn a_node_on_version_1_is_monitored_only() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        db.set_desired(
            &id,
            DesiredChange::Ceiling(Some(2)),
            "uid 0",
            "set a ceiling",
            1,
        )
        .unwrap()
        .unwrap();
        db.issue_command(&id, Operation::Drain, DAY, "uid 0", 1)
            .unwrap();
        assert!(db.record_session(&id, "ab", 1, None, 2, || true).unwrap());
        let err = db
            .set_desired(
                &id,
                DesiredChange::Ceiling(Some(3)),
                "uid 0",
                "set a ceiling",
                3,
            )
            .unwrap_err();
        assert!(err.is::<MonitoringOnly>(), "{err:#}");
        assert!(format!("{err:#}").contains("update its vk"), "{err:#}");
        let err = db
            .issue_command(&id, Operation::Undrain, DAY, "uid 0", 3)
            .unwrap_err();
        assert!(err.is::<MonitoringOnly>(), "{err:#}");
        // Nothing of either was stored or audited.
        assert_eq!(
            db.node(&id).unwrap().unwrap().desired.unwrap().ceiling,
            Some(2)
        );
        assert_eq!(db.node_commands(&id).unwrap().len(), 1);
        assert_eq!(db.audits(Some(&id), 10).unwrap().len(), 3);
        assert!(
            db.record_session(&id, "ab", STEERING, None, 4, || true)
                .unwrap()
        );
        db.issue_command(&id, Operation::Undrain, DAY, "uid 0", 5)
            .unwrap();
    }

    fn update_to(sha256: &str) -> Operation {
        Operation::Update {
            version: "0.84.0".into(),
            sha256: sha256.into(),
            size: 10,
            signature: None,
            force: false,
            within_secs: None,
        }
    }

    #[test]
    fn a_release_is_recorded_once_and_kept_while_a_node_updates_to_it() {
        let db = Db::open_memory().unwrap();
        let sha = "ab".repeat(32);
        let row = ReleaseRow {
            version: "0.84.0".into(),
            size: 10,
            signature: None,
            program: None,
            added_at: 5,
            added_by: "uid 0".into(),
        };
        db.add_release(&sha, &row, "uid 0").unwrap();
        assert!(db.add_release(&sha, &row, "uid 0").is_err());
        assert_eq!(db.resolve_release(&sha[..8]).unwrap().row, row);
        assert!(db.resolve_release("abab").is_err());
        assert!(db.resolve_release("ABABABAB").is_err());
        assert!(db.resolve_release("cdcdcdcd").is_err());
        let id = enrolled(&db);
        let cmd = db
            .issue_command(&id, update_to(&sha), DAY, "uid 0", 10)
            .unwrap();
        assert!(db.updating_to(&id, &sha, 11).unwrap());
        assert!(!db.updating_to(&id, &"cd".repeat(32), 11).unwrap());
        // Past its expiry, unanswered, it no longer counts.
        assert!(!db.updating_to(&id, &sha, cmd.expires_at).unwrap());
        let err = db.remove_release(&sha, "uid 0", 11).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("node {id} is still being updated")),
            "{err:#}"
        );
        db.record_ack(
            &id,
            &CommandAck {
                id: cmd.id,
                outcome: Outcome::Done,
            },
            12,
        )
        .unwrap();
        assert!(!db.updating_to(&id, &sha, 13).unwrap());
        assert!(db.remove_release(&sha, "uid 0", 13).unwrap());
        assert!(!db.remove_release(&sha, "uid 0", 13).unwrap());
        assert!(db.releases().unwrap().is_empty());
        let events: Vec<String> = db
            .audits(None, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(
            events.contains(&"uid 0 added release abababababab as vk 0.84.0".to_string()),
            "{events:?}"
        );
        assert!(
            events.contains(&"uid 0 removed release abababababab".to_string()),
            "{events:?}"
        );
    }

    /// A rollout is deleted, audited, once it has ended and no update it issued is under way;
    /// the web UI deletes only one that updated no node.
    #[test]
    fn an_ended_rollout_is_deleted_once_its_updates_are_over() {
        use crate::rollout::RolloutNode;
        let db = Db::open_memory().unwrap();
        let sha = "ab".repeat(32);
        let release = ReleaseRow {
            version: "0.84.0".into(),
            size: 10,
            signature: None,
            program: None,
            added_at: 5,
            added_by: "uid 0".into(),
        };
        db.add_release(&sha, &release, "uid 0").unwrap();
        let node = |status| RolloutNode {
            id: "12".repeat(16),
            hostname: "ci-1".into(),
            profile: "p".into(),
            wave: 0,
            planned_vk: None,
            status,
        };
        let updating = NodeStatus::Updating {
            command: "c".into(),
            since: 1,
            resume: NodeState::Ready,
            drained_at: None,
        };
        let row = |state, status| RolloutRow {
            release: sha.clone(),
            version: "0.84.0".into(),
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
            nodes: vec![node(status)],
        };
        let aborted = || RolloutState::Aborted {
            reason: "aborted by uid 0".into(),
        };
        let kept = [
            (
                RolloutState::Running,
                NodeStatus::Pending,
                "is running; abort it",
            ),
            (
                RolloutState::Paused {
                    reason: "paused".into(),
                },
                NodeStatus::Pending,
                "is paused; abort it",
            ),
            (
                aborted(),
                updating.clone(),
                "is aborted; an update it issued is still under way",
            ),
        ];
        for (n, (state, status, why)) in kept.into_iter().enumerate() {
            let id = format!("{n:02}").repeat(16);
            db.create_rollout(&id, &row(state, status), "uid 0")
                .unwrap();
            let err = db
                .delete_rollout(&id, DeleteRule::Ended, "uid 7", 2)
                .unwrap_err();
            assert!(err.is::<RolloutUndeletable>(), "{err:#}");
            assert!(format!("{err:#}").contains(why), "{err:#}");
            assert!(db.rollout(&id).unwrap().is_some());
            // Ended, so that the next one may start; the last one has already.
            let _ = db.steer_rollout(&id, RolloutAction::Abort, "uid 0", 2);
        }
        let operators = |r: &RolloutRow| r.undeletable(DeleteRule::UpdatedNoNode).is_none();
        assert!(!operators(&row(aborted(), updating)));
        let succeeded = row(RolloutState::Done, NodeStatus::Succeeded { at: 3 });
        assert!(succeeded.undeletable(DeleteRule::Ended).is_none() && !operators(&succeeded));
        let failed = |reason: &str, ran| NodeStatus::Failed {
            reason: reason.into(),
            at: 3,
            ran,
        };
        // Its update may have run, or may still: an admin's alone to delete.
        let ran = row(aborted(), failed("quarantined during its update", true));
        assert!(ran.undeletable(DeleteRule::Ended).is_none() && !operators(&ran));
        let refused = failed("refused: /opt/vk-next is not writable by this user", false);
        assert!(operators(&row(aborted(), refused.clone())));
        // A row from before the marker is taken to have run.
        let old: NodeStatus =
            serde_json::from_str(r#"{"status":"failed","reason":"refused: no","at":3}"#).unwrap();
        assert_eq!(old, failed("refused: no", true));

        let (done, ran_id, unused) = ("ef".repeat(16), "ab".repeat(16), "cd".repeat(16));
        db.create_rollout(&done, &succeeded, "uid 0").unwrap();
        db.create_rollout(&ran_id, &ran, "uid 0").unwrap();
        db.create_rollout(&unused, &row(aborted(), refused), "uid 0")
            .unwrap();
        let err = db
            .delete_rollout(&ran_id, DeleteRule::UpdatedNoNode, "uid 7", 4)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("is aborted; an update it issued may have run"),
            "{err:#}"
        );
        assert!(db.rollout(&ran_id).unwrap().is_some());
        assert_eq!(
            db.delete_rollout(&done, DeleteRule::Ended, "uid 7", 4)
                .unwrap(),
            Some(succeeded)
        );
        let delete_unused = || db.delete_rollout(&unused, DeleteRule::UpdatedNoNode, "uid 7", 4);
        assert!(delete_unused().unwrap().is_some());
        assert!(delete_unused().unwrap().is_none());
        assert!(db.rollout(&done).unwrap().is_none());
        let events: Vec<String> = db
            .audits(None, 2)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(
            events,
            [
                "uid 7 deleted rollout efefefef of vk 0.84.0",
                "uid 7 deleted rollout cdcdcdcd of vk 0.84.0"
            ]
        );
    }

    /// A hub restored from a backup may be behind the generation a node applied; it moves
    /// past the node's rather than send what the node would ignore.
    #[test]
    fn a_node_ahead_of_the_hub_gets_the_desired_state_reissued_past_it() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        db.set_desired(
            &id,
            DesiredChange::Ceiling(Some(4)),
            "uid 0",
            "set a ceiling",
            1,
        )
        .unwrap();
        let report = |applied: Option<u64>| Report {
            applied: applied.map(|generation| DesiredState {
                generation,
                ceiling: Some(4),
                ..DEFAULT_DESIRED
            }),
            ..Report::default()
        };
        db.record_report(&id, report(Some(1)), 2).unwrap();
        let generation = |db: &Db| db.node(&id).unwrap().unwrap().desired.unwrap().generation;
        assert_eq!(generation(&db), 1);
        db.record_report(&id, report(Some(9)), 3).unwrap();
        let desired = db.node(&id).unwrap().unwrap().desired.unwrap();
        assert_eq!((desired.generation, desired.ceiling), (10, Some(4)));
        // And a change takes the generation after both.
        db.record_report(&id, report(Some(12)), 4).unwrap();
        let next = db
            .set_desired(
                &id,
                DesiredChange::Ceiling(None),
                "uid 0",
                "lifted the ceiling",
                5,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.generation, 14);
        let events: Vec<String> = db
            .audits(Some(&id), 20)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(
            events.contains(
                &"the node applied generation 9, past this hub's 1: re-issued the desired \
                  state as generation 10"
                    .to_string()
            ),
            "{events:?}"
        );
        assert!(events.contains(&"applied generation 12".to_string()));
    }

    /// A hub with no desired state of its own for a node takes what the node applied, rather
    /// than lift the node's ceiling or resume its acquisition with the defaults.
    #[test]
    fn a_hub_without_desired_state_adopts_the_nodes() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let applied = DesiredState {
            generation: 3,
            ceiling: Some(2),
            acquisition: Acquisition::Stop,
            egress: None,
            settings: BTreeMap::new(),
        };
        let report = Report {
            applied: Some(applied.clone()),
            ..Report::default()
        };
        db.record_report(&id, report.clone(), 2).unwrap();
        assert_eq!(
            db.node(&id).unwrap().unwrap().desired,
            Some(applied.clone())
        );
        // Adopted once: the same report again changes nothing.
        db.record_report(&id, report, 3).unwrap();
        assert_eq!(db.node(&id).unwrap().unwrap().desired, Some(applied));
        let events: Vec<String> = db
            .audits(Some(&id), 20)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        let adopted = "adopted the node's desired state, generation 3";
        assert_eq!(
            events.iter().filter(|e| *e == adopted).count(),
            1,
            "{events:?}"
        );
        // A change goes on from it.
        let next = db
            .set_desired(
                &id,
                DesiredChange::Ceiling(None),
                "uid 0",
                "lifted the ceiling",
                4,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            next,
            DesiredState {
                generation: 4,
                ceiling: None,
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }
        );
        // A node that applied nothing gives the hub nothing to adopt.
        let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
        let Enrollment::Enrolled { node_id: fresh } =
            db.enroll(&token, "cc", "h", "peer p", 1).unwrap()
        else {
            panic!("expected an enrollment");
        };
        db.record_report(&fresh, Report::default(), 2).unwrap();
        assert_eq!(db.node(&fresh).unwrap().unwrap().desired, None);
    }

    /// With egress rules on, a node enforcing the Fallback gets it in its desired state, past
    /// what it applied, kept through its reports and moved by a change to the Fallback; with
    /// them off, or for a node that does not enforce it, it gets none.
    #[test]
    fn a_node_enforcing_the_fallback_is_steered_to_it() {
        use crate::store::{RuleChange, RuleMode};
        use vk_hub_proto::egress::HubPhase;
        let db = Db::open_memory().unwrap().with_egress_rules(true);
        let id = enrolled(&db);
        let other = {
            let (token, _) = db.create_token(DAY, "uid 0", 0).unwrap();
            let Enrollment::Enrolled { node_id } =
                db.enroll(&token, "bb", "h2", "peer p", 1).unwrap()
            else {
                panic!("expected an enrollment");
            };
            node_id
        };
        let fallback = |build: HubPhase| RuleChange {
            name: DEFAULT_RULE.into(),
            subject: None,
            run: Some(HubPhase::Unrestricted),
            build: Some(build),
            mode: Some(RuleMode::Enforce),
        };
        let none = HubPhase::Allow {
            names: Vec::new(),
            ips: Vec::new(),
        };
        // Before any node says it enforces it, the rule steers nobody.
        let (_, _, steered) = db
            .put_egress_rule(&fallback(none.clone()), false, "uid 0", 2)
            .unwrap();
        assert!(steered.is_empty());
        let applied = DesiredState {
            generation: 5,
            ceiling: Some(2),
            acquisition: Acquisition::Run,
            egress: None,
            settings: BTreeMap::new(),
        };
        let report = Report {
            applied: Some(applied.clone()),
            ..Report::default()
        };
        for node in [&id, &other] {
            db.record_report(node, report.clone(), 3).unwrap();
        }
        let enforcing = Inventory {
            egress_fallback: true,
            ..Inventory::default()
        };
        db.record_inventory(&id, enforcing, true, 4).unwrap();
        let desired = |node: &str| db.node(node).unwrap().unwrap().desired.unwrap();
        let wanted = desired(&id);
        assert_eq!(wanted.generation, 6);
        assert_eq!(wanted.ceiling, Some(2));
        let egress = wanted.egress.clone().unwrap();
        assert_eq!(
            (egress.rules.as_slice(), &egress.build),
            (&["default".to_string()][..], &none)
        );
        assert_eq!(desired(&other).egress, None);
        // The node's report of the generation before keeps the hub's.
        db.record_report(&id, report, 5).unwrap();
        assert_eq!(desired(&id), wanted);
        // A change to the Fallback moves it on, for the nodes that enforce it only.
        let (_, _, steered) = db
            .put_egress_rule(&fallback(HubPhase::Unrestricted), false, "uid 0", 6)
            .unwrap();
        assert_eq!(steered, std::slice::from_ref(&id));
        assert_eq!(desired(&id).generation, 7);
        assert_eq!(desired(&id).egress.unwrap().build, HubPhase::Unrestricted);
        // Rules off: the Fallback is lifted at the hub's start.
        let db = db.with_egress_rules(false);
        assert_eq!(db.steer_fallbacks(7).unwrap(), std::slice::from_ref(&id));
        let lifted = db.node(&id).unwrap().unwrap().desired.unwrap();
        assert_eq!((lifted.generation, lifted.egress), (8, None));
        let events: Vec<String> = db
            .audits(Some(&id), 20)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(
            events.contains(
                &"lifted the egress Fallback for the node's gitlab-runner jobs (generation 8)"
                    .to_string()
            ),
            "{events:?}"
        );
    }

    /// When the hub knows neither its desired state nor the node's applied state, operator
    /// changes override only the fields they set once the node reports its applied state.
    #[test]
    fn a_change_made_on_the_defaults_is_applied_onto_the_nodes_state() {
        let applied = DesiredState {
            generation: 7,
            ceiling: Some(2),
            acquisition: Acquisition::Stop,
            egress: None,
            settings: BTreeMap::new(),
        };
        let report = Report {
            applied: Some(applied.clone()),
            ..Report::default()
        };
        let outcome = |changes: &[DesiredChange]| {
            let db = Db::open_memory().unwrap();
            let id = enrolled(&db);
            for &change in changes {
                db.set_desired(&id, change, "uid 0", "changed", 1).unwrap();
            }
            db.record_report(&id, report.clone(), 2).unwrap();
            let row = db.node(&id).unwrap().unwrap();
            assert_eq!(row.set_on_defaults, None);
            let events: Vec<String> = db
                .audits(Some(&id), 20)
                .unwrap()
                .into_iter()
                .map(|r| r.event)
                .collect();
            (row.desired.unwrap(), events)
        };
        let state = |ceiling, acquisition| DesiredState {
            generation: 8,
            ceiling,
            acquisition,
            egress: None,
            settings: BTreeMap::new(),
        };
        let (desired, events) = outcome(&[DesiredChange::Ceiling(Some(5))]);
        assert_eq!(desired, state(Some(5), Acquisition::Stop));
        let merged = "applied the operator's change onto the node's desired state, generation 8";
        assert!(events.contains(&merged.to_string()), "{events:?}");
        // Resuming is a change even though the defaults already run acquisition.
        let (desired, _) = outcome(&[DesiredChange::Acquisition(Acquisition::Run)]);
        assert_eq!(desired, state(Some(2), Acquisition::Run));
        let (desired, _) = outcome(&[
            DesiredChange::Ceiling(Some(5)),
            DesiredChange::Acquisition(Acquisition::Run),
        ]);
        assert_eq!(desired, state(Some(5), Acquisition::Run));
        // What the node already applied needs no new generation.
        let (desired, events) = outcome(&[DesiredChange::Ceiling(Some(2))]);
        assert_eq!(desired, applied);
        let adopted = "adopted the node's desired state, generation 7";
        assert!(events.contains(&adopted.to_string()), "{events:?}");

        // A report without what the node applied leaves the change for the next one.
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        db.set_desired(&id, DesiredChange::Ceiling(Some(5)), "uid 0", "changed", 1)
            .unwrap();
        db.record_report(&id, Report::default(), 2).unwrap();
        db.record_report(&id, report.clone(), 3).unwrap();
        let desired = db.node(&id).unwrap().unwrap().desired.unwrap();
        assert_eq!(desired, state(Some(5), Acquisition::Stop));

        // A node behind the hub's generations is never sent an older one: the hub's stands
        // when it carries the change, and one past it is issued when it does not.
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        for (ceiling, now) in [(4, 1), (5, 2), (4, 3)] {
            db.set_desired(
                &id,
                DesiredChange::Ceiling(Some(ceiling)),
                "uid 0",
                "changed",
                now,
            )
            .unwrap();
        }
        let behind = Report {
            applied: Some(DesiredState {
                generation: 1,
                ceiling: Some(4),
                acquisition: Acquisition::Run,
                egress: None,
                settings: BTreeMap::new(),
            }),
            ..Report::default()
        };
        db.record_report(&id, behind, 4).unwrap();
        let ours = DesiredState {
            generation: 3,
            ceiling: Some(4),
            acquisition: Acquisition::Run,
            egress: None,
            settings: BTreeMap::new(),
        };
        assert_eq!(db.node(&id).unwrap().unwrap().desired, Some(ours.clone()));
        let caught_up = Report {
            applied: Some(ours.clone()),
            ..Report::default()
        };
        db.record_report(&id, caught_up, 5).unwrap();
        assert_eq!(db.node(&id).unwrap().unwrap().desired, Some(ours));
        let events: Vec<String> = db
            .audits(Some(&id), 20)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(
            !events.iter().any(|e| e.starts_with("the node applied")),
            "{events:?}"
        );
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        for (ceiling, now) in [(4, 1), (5, 2)] {
            db.set_desired(
                &id,
                DesiredChange::Ceiling(Some(ceiling)),
                "uid 0",
                "changed",
                now,
            )
            .unwrap();
        }
        let stopped = Report {
            applied: Some(DesiredState {
                generation: 1,
                ceiling: Some(4),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }),
            ..Report::default()
        };
        db.record_report(&id, stopped, 3).unwrap();
        let desired = db.node(&id).unwrap().unwrap().desired.unwrap();
        assert_eq!(
            desired,
            DesiredState {
                generation: 3,
                ceiling: Some(5),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }
        );

        // A node that reported first is adopted, and a change goes on from its state.
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        db.record_report(&id, report.clone(), 1).unwrap();
        let next = db
            .set_desired(&id, DesiredChange::Ceiling(Some(5)), "uid 0", "changed", 2)
            .unwrap()
            .unwrap();
        assert_eq!(next, state(Some(5), Acquisition::Stop));
        assert_eq!(db.node(&id).unwrap().unwrap().set_on_defaults, None);
    }

    /// The hub's settings override the node's through operator changes made before its report
    /// and reissues past its generation. Unsupported nodes receive none. The node's settings
    /// report is kept with strings safe to display.
    #[test]
    fn a_nodes_settings_are_kept_and_shown_safely() {
        use vk_hub_proto::{Setting, SettingSource};
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        db.set_desired(&id, DesiredChange::Ceiling(Some(5)), "uid 0", "changed", 1)
            .unwrap();
        let settings =
            BTreeMap::from([("executor.vm.max_cpus".to_string(), serde_json::json!(16))]);
        let report = Report {
            applied: Some(DesiredState {
                generation: 7,
                ceiling: None,
                acquisition: Acquisition::Run,
                egress: None,
                settings: settings.clone(),
            }),
            settings: Some(SettingsReport {
                effective: BTreeMap::from([(
                    "registry".to_string(),
                    Setting {
                        value: Some(serde_json::json!({"repo": "reg\x1b[2Jistry", "n": ["a\x07"]})),
                        source: SettingSource::Local,
                    },
                )]),
                refused: BTreeMap::from([("state\x1b_dir".to_string(), "no\x1b".to_string())]),
            }),
            ..Report::default()
        };
        db.record_report(&id, report, 2).unwrap();
        let row = db.node(&id).unwrap().unwrap();
        let desired = row.desired.unwrap();
        assert_eq!((desired.generation, desired.ceiling), (8, Some(5)));
        assert!(desired.settings.is_empty());
        let shown = row.report.unwrap().settings.unwrap();
        // A hub restored from before the node's generation re-issues its own state.
        let ahead = Report {
            applied: Some(DesiredState {
                generation: 20,
                ceiling: None,
                acquisition: Acquisition::Run,
                egress: None,
                settings: settings.clone(),
            }),
            ..Report::default()
        };
        db.record_report(&id, ahead, 3).unwrap();
        let desired = db.node(&id).unwrap().unwrap().desired.unwrap();
        assert_eq!((desired.generation, desired.ceiling), (21, Some(5)));
        assert!(desired.settings.is_empty());
        let text = serde_json::to_string(&shown).unwrap();
        assert!(
            !text.contains("\\u001b") && !text.contains("\\u0007"),
            "{text}"
        );
        assert_eq!(shown.effective["registry"].source, SettingSource::Local);
    }

    /// The release keys a node reports are kept, made safe to show.
    #[test]
    fn a_nodes_release_keys_are_kept_and_shown_safely() {
        use vk_hub_proto::{ReleaseKeySource, ReleaseKeys};
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let report = Report {
            release_keys: Some(ReleaseKeys {
                keys: vec!["k\x1b[2J".into(); MAX_INVENTORY_ITEMS + 1],
                source: Some(ReleaseKeySource::Local),
                required: true,
            }),
            ..Report::default()
        };
        db.record_report(&id, report, 2).unwrap();
        let shown = db.node(&id).unwrap().unwrap().report.unwrap();
        let shown = shown.release_keys.unwrap();
        assert_eq!(shown.keys.len(), MAX_INVENTORY_ITEMS);
        assert!(shown.keys.iter().all(|k| !k.contains('\x1b')), "{shown:?}");
        assert_eq!(
            (shown.source, shown.required),
            (Some(ReleaseKeySource::Local), true)
        );
    }

    /// A hub of protocol version 1 rewrites a node's row without its desired state or what the
    /// node applied. A change made in the version-2 session before the node's first report is
    /// applied onto the node's state all the same.
    #[test]
    fn a_change_after_a_version_1_rewrite_is_applied_onto_the_nodes_state() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        // The row as such a hub leaves it: a report without what the node applied.
        db.record_report(&id, Report::default(), 2).unwrap();
        assert!(
            db.record_session(&id, "ab", STEERING, None, 3, || true)
                .unwrap()
        );
        db.set_desired(
            &id,
            DesiredChange::Acquisition(Acquisition::Stop),
            "uid 0",
            "stopped acquisition",
            4,
        )
        .unwrap()
        .unwrap();
        let report = Report {
            applied: Some(DesiredState {
                generation: 3,
                ceiling: Some(2),
                acquisition: Acquisition::Run,
                egress: None,
                settings: BTreeMap::new(),
            }),
            ..Report::default()
        };
        db.record_report(&id, report, 5).unwrap();
        assert_eq!(
            db.node(&id).unwrap().unwrap().desired,
            Some(DesiredState {
                generation: 4,
                ceiling: Some(2),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            })
        );
    }

    #[test]
    fn commands_keep_their_issue_order_in_one_second_and_across_a_clock_step() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let ops = [Operation::Drain, Operation::Undrain];
        // Eight in one second, then one after the clock stepped back.
        let issued: Vec<Command> = (0..9)
            .map(|i| {
                let now = if i < 8 { 10 } else { 5 };
                db.issue_command(&id, ops[i % 2].clone(), DAY, "uid 0", now)
                    .unwrap()
            })
            .collect();
        assert_eq!(db.pending_commands(&id, 10).unwrap(), issued);
        let listed: Vec<Command> = db
            .node_commands(&id)
            .unwrap()
            .into_iter()
            .map(|r| r.command)
            .collect();
        assert_eq!(listed, issued);
    }

    #[test]
    fn settled_commands_are_pruned_and_go_with_their_node() {
        let db = Db::open_memory().unwrap();
        let id = enrolled(&db);
        let old = db
            .issue_command(&id, Operation::Release, DAY, "uid 0", 0)
            .unwrap();
        let ack = CommandAck {
            id: old.id,
            outcome: Outcome::Done,
        };
        db.record_ack(&id, &ack, 1).unwrap();
        // Under way, however old, stays.
        let running = db
            .issue_command(&id, Operation::Drain, DAY, "uid 0", 1)
            .unwrap();
        let ack = CommandAck {
            id: running.id.clone(),
            outcome: Outcome::Accepted,
        };
        db.record_ack(&id, &ack, 1).unwrap();
        db.issue_command(&id, Operation::Release, DAY, "uid 0", 2 + COMMAND_KEEP)
            .unwrap();
        let kept: Vec<String> = db
            .node_commands(&id)
            .unwrap()
            .into_iter()
            .map(|r| r.command.id)
            .collect();
        assert_eq!(kept.len(), 2);
        assert!(kept.contains(&running.id));
        assert!(db.remove_node(&id, "uid 0", 3 + COMMAND_KEEP).unwrap());
        assert!(db.node_commands(&id).unwrap().is_empty());
    }

    #[test]
    fn old_audit_rows_are_pruned() {
        let db = Db::open_memory().unwrap();
        let txn = db.db.begin_write().unwrap();
        for i in 0..AUDIT_MAX + 5 {
            append_audit(&txn, Some("n"), "uid 0", &format!("e{i}"), i).unwrap();
        }
        txn.commit().unwrap();
        let txn = db.db.begin_read().unwrap();
        let rows = redb::ReadableTableMetadata::len(&txn.open_table(AUDIT).unwrap()).unwrap();
        let indexed =
            redb::ReadableTableMetadata::len(&txn.open_table(AUDIT_BY_NODE).unwrap()).unwrap();
        assert!(
            rows <= AUDIT_MAX && rows > AUDIT_MAX - AUDIT_PRUNE,
            "{rows}"
        );
        assert_eq!(rows, indexed);
        let by_who =
            redb::ReadableTableMetadata::len(&txn.open_table(audit::AUDIT_BY_WHO).unwrap())
                .unwrap();
        assert_eq!(rows, by_who);
        drop(txn);
        assert_eq!(
            db.audits(Some("n"), 1).unwrap()[0].event,
            format!("e{}", AUDIT_MAX + 4)
        );
    }

    #[test]
    fn the_audit_log_reads_back_in_order_and_by_node() {
        let db = Db::open_memory().unwrap();
        for i in 0..5u64 {
            let node = if i % 2 == 0 { Some("a") } else { Some("b") };
            let txn = db.db.begin_write().unwrap();
            append_audit(&txn, node, "uid 0", &format!("event {i}"), i).unwrap();
            txn.commit().unwrap();
        }
        let txn = db.db.begin_write().unwrap();
        append_audit(&txn, None, "uid 0", "issued a token\u{1b}[2J", 9).unwrap();
        txn.commit().unwrap();
        let all = db.audits(None, 100).unwrap();
        assert_eq!(all.len(), 6);
        assert_eq!(all[5].event, "issued a token[2J");
        let a: Vec<_> = db
            .audits(Some("a"), 2)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert_eq!(a, ["event 2", "event 4"]);
    }

    #[test]
    fn a_sign_in_link_opens_one_session_that_ends_by_expiry_or_logout() {
        let db = Db::open_memory().unwrap();
        assert!(
            db.create_login(Role::Viewer, Duration::ZERO, "uid 0", 0)
                .is_err()
        );
        assert!(
            db.create_login(Role::Viewer, MAX_LOGIN_TTL + DAY, "uid 0", 0)
                .is_err()
        );
        let (link, expires) = db
            .create_login(Role::Operator, Duration::from_secs(600), "uid 7", 1000)
            .unwrap();
        assert!(link.starts_with(LOGIN_PREFIX));
        assert_eq!(expires, 1600);
        // Expired, a link opens nothing, and is not spent by trying.
        assert!(db.redeem_login(&link, 1600).unwrap().is_none());
        let (secret, session) = db.redeem_login(&link, 1100).unwrap().unwrap();
        assert!(db.redeem_login(&link, 1101).unwrap().is_none());
        assert_eq!(session.role, Role::Operator);
        assert_eq!(session.issued_by, "uid 7");
        assert_eq!(session.expires_at, 1100 + UI_SESSION_TTL.as_secs());
        assert_eq!(
            session.principal(),
            format!("ui session {} (operator)", session.id)
        );
        assert_eq!(db.ui_session(&secret, 1200).unwrap(), Some(session.clone()));
        assert!(
            db.ui_session(&secret, session.expires_at)
                .unwrap()
                .is_none()
        );
        assert!(db.ui_session(&link, 1200).unwrap().is_none());
        // Neither secret nor link is in the file, only their hashes.
        let txn = db.db.begin_read().unwrap();
        for table in [UI_SESSIONS, UI_LOGINS] {
            for entry in txn.open_table(table).unwrap().iter().unwrap() {
                let (k, v) = entry.unwrap();
                assert!(!k.value().contains(&secret) && !k.value().contains(&link));
                let v = String::from_utf8_lossy(v.value()).to_string();
                assert!(!v.contains(&secret) && !v.contains(&link));
            }
        }
        drop(txn);

        let (other, _) = db
            .create_login(Role::Viewer, Duration::from_secs(600), "uid 7", 1000)
            .unwrap();
        let (other, _) = db.redeem_login(&other, 1100).unwrap().unwrap();
        assert_eq!(db.ui_sessions(1200).unwrap().len(), 2);
        assert_eq!(db.end_ui_sessions(Some("nope"), "uid 0", 1200).unwrap(), 0);
        assert_eq!(
            db.end_ui_sessions(Some(&session.id), "uid 0", 1200)
                .unwrap(),
            1
        );
        assert!(db.ui_session(&secret, 1200).unwrap().is_none());
        assert!(db.ui_session(&other, 1200).unwrap().is_some());
        assert_eq!(db.end_ui_sessions(None, "uid 0", 1200).unwrap(), 1);
        assert!(db.ui_sessions(1200).unwrap().is_empty());
        let events: Vec<String> = db
            .audits(None, 20)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(
            events.contains(
                &"uid 7 issued a sign-in link for the operator role, valid for 600s".to_string()
            ),
            "{events:?}"
        );
        assert!(
            events.contains(&format!("uid 0 ended {}", session.principal())),
            "{events:?}"
        );
    }

    /// A session opened through OIDC carries who signed in: in its principal, so the audit
    /// log names them for everything it does, and in the listing. A row written before
    /// sessions had an identity still reads.
    #[test]
    fn an_oidc_session_names_who_signed_in() {
        let db = Db::open_memory().unwrap();
        db.grant_account("alice@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        let (secret, session) = db
            .create_oidc_session(
                Some("alice@example.com"),
                "alice@example.com",
                "https://idp",
                1000,
                || true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            session.principal(),
            format!("ui session {} (operator, alice@example.com)", session.id)
        );
        assert_eq!(
            db.ui_session(&secret, 1001).unwrap().as_ref(),
            Some(&session)
        );
        assert_eq!(db.ui_sessions(1001).unwrap(), vec![session.clone()]);
        let audit = db.audits(None, 10).unwrap();
        assert!(
            audit.iter().any(|r| r.actor == session.principal()
                && r.event
                    .ends_with("signed in as alice@example.com through https://idp")),
            "{audit:?}"
        );
        assert_eq!(
            db.end_ui_session(&secret, &session.principal(), 1002)
                .unwrap(),
            1
        );

        let old: UiSessionRow = serde_json::from_str(
            r#"{"role":"viewer","issued_by":"uid 0","created_at":1,"expires_at":2}"#,
        )
        .unwrap();
        assert_eq!(old.identity, None);
    }

    /// Asked to keep an operator, a change never takes the role from the last address granted
    /// it, and a refused one changes and audits nothing.
    #[test]
    fn the_last_operator_grant_is_kept_when_asked() {
        let db = Db::open_memory().unwrap();
        let change = |email: &str, role| db.change_account(email, role, true, "uid 0", 10);
        change("a@example.com", Some(Role::Operator)).unwrap();
        change("b@example.com", Some(Role::Viewer)).unwrap();
        let refused = |r: Result<AccountChange>| r.unwrap_err().is::<LastOperator>();
        assert!(refused(change("a@example.com", Some(Role::Viewer))));
        assert!(refused(change("a@example.com", None)));
        assert_eq!(
            db.oidc_role(Some("a@example.com")).unwrap(),
            Some(Role::Operator)
        );
        // Nothing is audited for a refused change.
        assert_eq!(db.audits(None, 10).unwrap().len(), 2);
        // A viewer's grant goes whatever is left; another operator lets the first go.
        change("b@example.com", None).unwrap();
        change("c@example.com", Some(Role::Operator)).unwrap();
        change("a@example.com", None).unwrap();
        assert!(refused(change("C@example.com", Some(Role::Viewer))));
        // Not asked, the last goes as the admin socket lets it.
        db.revoke_account("c@example.com", "uid 0", 11).unwrap();
        assert!(db.accounts().unwrap().is_empty());
    }

    /// A grant is kept by address and audited with who made it; granting the same role again
    /// changes nothing, and a revoke removes it. A database from before grants opens with
    /// none.
    #[test]
    fn grants_are_kept_replaced_and_revoked() {
        let db = Db::open_memory().unwrap();
        let grant = |role| db.grant_account("bob@example.com", role, "uid 1000", 10);
        assert_eq!(
            grant(Role::Viewer).unwrap(),
            AccountChange {
                previous: None,
                ended: 0
            }
        );
        assert_eq!(
            grant(Role::Viewer).unwrap().previous,
            Some(Role::Viewer),
            "unchanged"
        );
        assert_eq!(grant(Role::Operator).unwrap().previous, Some(Role::Viewer));
        assert_eq!(
            db.oidc_role(Some("Bob@Example.COM")).unwrap(),
            Some(Role::Operator)
        );
        assert_eq!(
            db.accounts().unwrap(),
            vec![(
                "bob@example.com".to_string(),
                AccountRow {
                    role: Role::Operator,
                    granted_by: "uid 1000".into(),
                    granted_at: 10
                }
            )]
        );
        let change = db.revoke_account("bob@example.com", "uid 0", 11).unwrap();
        assert_eq!(change.previous, Some(Role::Operator));
        assert_eq!(db.oidc_role(Some("bob@example.com")).unwrap(), None);
        assert_eq!(
            db.revoke_account("bob@example.com", "uid 0", 12)
                .unwrap()
                .previous,
            None
        );
        let events: Vec<(String, String)> = db
            .audits(None, 10)
            .unwrap()
            .into_iter()
            .map(|r| (r.actor, r.event))
            .collect();
        assert_eq!(
            events,
            [
                (
                    "uid 1000".into(),
                    "uid 1000 granted bob@example.com the viewer role".into()
                ),
                (
                    "uid 1000".into(),
                    "uid 1000 granted bob@example.com the operator role, replacing viewer".into()
                ),
                (
                    "uid 0".into(),
                    "uid 0 revoked bob@example.com's grant of the operator role".into()
                ),
            ]
        );

        let old = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .unwrap();
        let txn = old.begin_write().unwrap();
        txn.open_table(NODES).unwrap();
        txn.open_table(UI_SESSIONS).unwrap();
        txn.commit().unwrap();
        assert!(Db::init(old).unwrap().accounts().unwrap().is_empty());
    }

    /// A sealed database's file, copied as a release would find it once this process is gone,
    /// opens without a repair and holds what was written at [`Durability::None`] too; one not
    /// sealed needs the repair. Writes wait while it is sealed.
    #[test]
    fn a_sealed_database_reopens_without_a_repair() {
        const T: TableDefinition<u64, u64> = TableDefinition::new("seal_test");
        let dir = std::env::temp_dir().join(format!("vk-hub-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hub.redb");
        let db = Arc::new(Db::open(&path).unwrap());
        let write = |db: &Db, key: u64| {
            let mut txn = db.db.begin_write().unwrap();
            txn.set_durability(Durability::None).unwrap();
            txn.open_table(T).unwrap().insert(key, key).unwrap();
            txn.commit().unwrap();
        };
        // Reopen a copy of the file as it is now: whether it needed a repair, and the rows.
        let reopen = |tag: &str| {
            let copy = dir.join(format!("{tag}.redb"));
            std::fs::copy(&path, &copy).unwrap();
            let repaired = Arc::new(AtomicU64::new(0));
            let seen = repaired.clone();
            let reopened = Database::builder()
                .set_repair_callback(move |_| {
                    seen.fetch_add(1, Ordering::SeqCst);
                })
                .open(&copy)
                .unwrap();
            let txn = reopened.begin_read().unwrap();
            let rows = match txn.open_table(T) {
                Ok(t) => redb::ReadableTableMetadata::len(&t).unwrap(),
                Err(_) => 0,
            };
            (repaired.load(Ordering::SeqCst) > 0, rows)
        };
        write(&db, 1);
        assert!(
            reopen("unsealed").0,
            "a crash after a non-durable commit needs a repair"
        );
        write(&db, 2);
        db.seal().unwrap();
        assert_eq!(reopen("sealed"), (false, 2));
        let writer = std::thread::spawn({
            let db = db.clone();
            move || write(&db, 3)
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!writer.is_finished(), "a write began while sealed");
        db.unseal();
        writer.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sign-in gets its address's grant, else the `*` grant's viewer role — with or without
    /// a verified email — else none; `*` is never an operator.
    #[test]
    fn a_sign_in_gets_its_own_grant_else_anyones() {
        let db = Db::open_memory().unwrap();
        db.grant_account("ops@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        assert_eq!(db.oidc_role(Some("x@y")).unwrap(), None);
        assert_eq!(
            db.oidc_role(None).unwrap(),
            None,
            "no verified email, no role"
        );
        let err = db
            .grant_account(ANYONE, Role::Operator, "uid 0", 1)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("only be granted the viewer"),
            "{err:#}"
        );
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 1).unwrap();
        assert_eq!(db.oidc_role(Some("x@y")).unwrap(), Some(Role::Viewer));
        assert_eq!(db.oidc_role(None).unwrap(), Some(Role::Viewer));
        assert_eq!(
            db.oidc_role(Some("OPS@example.com")).unwrap(),
            Some(Role::Operator)
        );
        // The default role admits whoever no grant names, after the address's and `*`'s. An
        // operator default, which the config refuses, only tells `*`'s viewer apart from it.
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(ACCOUNTS).unwrap();
        assert_eq!(
            oidc_role_in(&table, Some("x@y"), Some(Role::Operator)).unwrap(),
            Some((Role::Viewer, true))
        );
        assert_eq!(
            oidc_role_in(&table, Some("ops@example.com"), Some(Role::Viewer)).unwrap(),
            Some((Role::Operator, false))
        );
        drop((table, txn));
        // ASCII case only: the Kelvin sign is not a `k`.
        db.revoke_account(ANYONE, "uid 0", 2).unwrap();
        db.grant_account("kim@example.com", Role::Viewer, "uid 0", 2)
            .unwrap();
        assert_eq!(db.oidc_role(Some("\u{212a}im@example.com")).unwrap(), None);
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(ACCOUNTS).unwrap();
        assert_eq!(
            oidc_role_in(&table, Some("nobody@example.com"), Some(Role::Viewer)).unwrap(),
            Some((Role::Viewer, true))
        );
        assert_eq!(
            oidc_role_in(&table, Some("nobody@example.com"), None).unwrap(),
            None
        );
    }

    /// A sign-in reads its grant in the write that opens its session: once a revoke has
    /// committed, no session is opened on the role it took away.
    #[test]
    fn a_sign_in_after_a_revoke_opens_no_session() {
        let db = Db::open_memory().unwrap();
        db.grant_account("ops@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        db.revoke_account("ops@example.com", "uid 0", 2).unwrap();
        let opened = db
            .create_oidc_session(
                Some("ops@example.com"),
                "ops@example.com",
                "https://idp",
                3,
                || true,
            )
            .unwrap();
        assert!(opened.is_none());
        assert!(db.ui_sessions(3).unwrap().is_empty());
        // `*` admits as a viewer whom no grant of their own names.
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 4).unwrap();
        let (_, session) = db
            .create_oidc_session(
                Some("OPS@example.com"),
                "ops@example.com",
                "https://idp",
                5,
                || true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(session.role, Role::Viewer);
    }

    /// One identity holds at most [`MAX_OIDC_SESSIONS`] sessions: signing in past that ends
    /// its oldest, and no one else's.
    #[test]
    fn a_sign_in_past_the_cap_ends_the_oldest_session() {
        let db = Db::open_memory().unwrap();
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 1).unwrap();
        let open = |who: &str, now: u64| {
            db.create_oidc_session(None, who, "https://idp", now, || true)
                .unwrap()
                .unwrap()
                .1
        };
        let other = open("sub other", 99);
        let first: Vec<UiSession> = (0..MAX_OIDC_SESSIONS as u64)
            .map(|n| open("sub s", 100 + n))
            .collect();
        let newest = open("sub s", 200);
        let live = db.ui_sessions(201).unwrap();
        let own: Vec<&UiSession> = live
            .iter()
            .filter(|s| s.identity.as_deref() == Some("sub s"))
            .collect();
        assert_eq!(own.len(), MAX_OIDC_SESSIONS);
        assert!(!live.contains(&first[0]), "{live:?}");
        assert!(live.contains(&first[1]) && live.contains(&newest) && live.contains(&other));
        assert!(
            !db.audits(None, 100)
                .unwrap()
                .iter()
                .any(|r| r.event.contains("ended")),
            "evictions are not audited"
        );
    }

    /// A sign-in its own grant admits is always audited; one only `*` admits, as the caller's
    /// `audit_anyone` says, and only it asks.
    #[test]
    fn only_a_sign_in_by_anyones_grant_may_go_unaudited() {
        let db = Db::open_memory().unwrap();
        db.grant_account("ops@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 1).unwrap();
        let sign_ins = |db: &Db| {
            db.audits(None, 100)
                .unwrap()
                .iter()
                .filter(|r| r.event.contains(" signed in as "))
                .count()
        };
        let asked = std::cell::Cell::new(0);
        let open = |email: &str, audit: bool| {
            db.create_oidc_session(Some(email), email, "https://idp", 10, || {
                asked.set(asked.get() + 1);
                audit
            })
            .unwrap()
            .unwrap();
        };
        open("ops@example.com", false);
        assert_eq!((sign_ins(&db), asked.get()), (1, 0));
        open("eve@example.com", false);
        assert_eq!((sign_ins(&db), asked.get()), (1, 1));
        assert_eq!(db.ui_sessions(11).unwrap().len(), 2, "opened all the same");
        open("eve@example.com", true);
        assert_eq!((sign_ins(&db), asked.get()), (2, 2));
    }

    /// The default role admits, in that role, whoever no grant names, `*` included, and is
    /// audited as a sign-in `*` admits; an address's own grant still wins.
    #[test]
    fn a_default_role_admits_whoever_no_grant_names() {
        let db = Db::open_memory()
            .unwrap()
            .with_oidc_default_role(Role::Viewer);
        db.grant_account("ops@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        let asked = std::cell::Cell::new(0);
        let open = |email: Option<&str>, who: &str| {
            db.create_oidc_session(email, who, "https://idp", 10, || {
                asked.set(asked.get() + 1);
                false
            })
            .unwrap()
            .unwrap()
            .1
        };
        assert_eq!(
            open(Some("eve@example.com"), "eve@example.com").role,
            Role::Viewer
        );
        assert_eq!(asked.get(), 1, "audited as `*`'s");
        assert_eq!(open(None, "sub user-9").role, Role::Viewer);
        assert_eq!(asked.get(), 2);
        assert_eq!(
            open(Some("ops@example.com"), "ops@example.com").role,
            Role::Operator
        );
        assert_eq!(asked.get(), 2, "its own grant is always audited");
        let sign_ins = db
            .audits(None, 100)
            .unwrap()
            .iter()
            .filter(|r| r.event.contains(" signed in as "))
            .count();
        assert_eq!(sign_ins, 1);
    }

    /// A revoke spares the sessions the default role would admit again, and ends those that
    /// hold more.
    #[test]
    fn a_revoke_spares_what_the_default_role_admits() {
        let db = Db::open_memory()
            .unwrap()
            .with_oidc_default_role(Role::Viewer);
        let dan = "dan@example.com";
        let open = |who: &str| {
            db.create_oidc_session(Some(who), who, "https://idp", 100, || true)
                .unwrap()
                .unwrap();
        };
        db.grant_account(dan, Role::Viewer, "uid 0", 1).unwrap();
        open(dan);
        db.grant_account(dan, Role::Operator, "uid 0", 1).unwrap();
        open(dan);
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 1).unwrap();
        open("eve@example.com");
        assert_eq!(db.revoke_account(dan, "uid 0", 101).unwrap().ended, 1);
        assert_eq!(db.revoke_account(ANYONE, "uid 0", 101).unwrap().ended, 0);
        let mut alive: Vec<_> = db
            .ui_sessions(101)
            .unwrap()
            .into_iter()
            .map(|s| (s.role, s.identity.unwrap()))
            .collect();
        alive.sort();
        assert_eq!(
            alive,
            [
                (Role::Viewer, dan.to_string()),
                (Role::Viewer, "eve@example.com".to_string())
            ]
        );
    }

    /// At startup, the OIDC sessions that hold more than the grants and the default role now
    /// give end, audited; the rest, and those links opened, stay.
    #[test]
    fn a_removed_default_role_ends_its_sessions_at_startup() {
        let mut db = Db::open_memory()
            .unwrap()
            .with_oidc_default_role(Role::Viewer);
        db.grant_account("ops@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        db.grant_account("bob@example.com", Role::Viewer, "uid 0", 1)
            .unwrap();
        for (email, who) in [
            (Some("ops@example.com"), "ops@example.com"),
            (Some("Bob@example.com"), "bob@example.com"),
            (Some("eve@example.com"), "eve@example.com"),
            (None, "sub user-9"),
        ] {
            db.create_oidc_session(email, who, "https://idp", 100, || true)
                .unwrap()
                .unwrap();
        }
        let (token, _) = db
            .create_login(Role::Operator, Duration::from_secs(60), "uid 0", 100)
            .unwrap();
        db.redeem_login(&token, 100).unwrap().unwrap();
        assert_eq!(db.end_oidc_sessions_above_grants("hub", 101).unwrap(), 0);
        db.oidc_default_role = None;
        assert_eq!(db.end_oidc_sessions_above_grants("hub", 101).unwrap(), 2);
        let mut alive: Vec<_> = db
            .ui_sessions(101)
            .unwrap()
            .into_iter()
            .map(|s| (s.role, s.identity))
            .collect();
        alive.sort();
        assert_eq!(
            alive,
            [
                (Role::Viewer, Some("bob@example.com".to_string())),
                (Role::Operator, None),
                (Role::Operator, Some("ops@example.com".to_string())),
            ]
        );
        let audit = db.audits(None, 10).unwrap();
        assert!(
            audit.iter().any(|r| r.actor == "hub"
                && r.event.starts_with("hub ended ui session ")
                && r.event.ends_with("(viewer, eve@example.com)")),
            "{audit:?}"
        );
        assert_eq!(db.end_oidc_sessions_above_grants("hub", 101).unwrap(), 0);
    }

    #[test]
    fn an_email_is_normalized_to_ascii_lowercase() {
        assert_eq!(
            normalize_email("Alice@Example.COM").as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            normalize_email("\u{212a}im@example.com").as_deref(),
            Some("\u{212a}im@example.com")
        );
        for bad in [
            "alice",
            "",
            "a @b",
            "a@b\n",
            "a@\u{202e}b",
            "a@b\u{200b}",
            "*",
        ] {
            assert_eq!(normalize_email(bad), None, "{bad:?}");
        }
        assert_eq!(account_key("*").as_deref(), Some("*"));
        assert_eq!(account_key("A@B").as_deref(), Some("a@b"));
        assert_eq!(account_key("**"), None);
    }

    /// A change to a grant ends the sessions it covers that hold more than a sign-in now gets,
    /// and no one else's: not another address's, and not one a link opened. `*`'s covers every
    /// OIDC session not covered by a grant of its own.
    #[test]
    fn a_lowered_grant_ends_the_sessions_that_hold_more() {
        let db = Db::open_memory().unwrap();
        let open = |email: Option<&str>, who: &str| {
            db.create_oidc_session(email, who, "https://idp", 100, || true)
                .unwrap()
                .unwrap()
        };
        // Opened at the same second, so sorted.
        let alive = |db: &Db| -> Vec<(Role, Option<String>)> {
            let mut alive: Vec<_> = db
                .ui_sessions(101)
                .unwrap()
                .into_iter()
                .map(|s| (s.role, s.identity))
                .collect();
            alive.sort();
            alive
        };
        let dan = "dan@example.com";
        // A viewer, then raised to operator: a session in each role.
        db.grant_account(dan, Role::Viewer, "uid 0", 1).unwrap();
        open(Some(dan), dan);
        db.grant_account(dan, Role::Operator, "uid 0", 1).unwrap();
        open(Some(dan), dan);
        db.grant_account("erin@example.com", Role::Operator, "uid 0", 1)
            .unwrap();
        open(Some("erin@example.com"), "erin@example.com");
        db.grant_account(ANYONE, Role::Viewer, "uid 0", 1).unwrap();
        open(None, "sub user-9");
        let (token, _) = db
            .create_login(Role::Operator, Duration::from_secs(60), "uid 0", 100)
            .unwrap();
        db.redeem_login(&token, 100).unwrap().unwrap();

        // Lowered to viewer: dan's operator session ends, his viewer one stays.
        let change = db
            .grant_account("dan@example.com", Role::Viewer, "uid 0", 101)
            .unwrap();
        assert_eq!(change.ended, 1);
        let dan = Some("dan@example.com".to_string());
        let erin = Some("erin@example.com".to_string());
        let sub = Some("sub user-9".to_string());
        assert_eq!(
            alive(&db),
            [
                (Role::Viewer, dan.clone()),
                (Role::Viewer, sub.clone()),
                (Role::Operator, None),
                (Role::Operator, erin.clone())
            ]
        );
        // Revoked while `*` still makes him a viewer: his viewer session stays.
        let change = db.revoke_account("DAN@example.com", "uid 0", 101).unwrap();
        assert_eq!(change.ended, 0);
        // `*` revoked: every viewer it admitted ends — dan's and the one with no email — but
        // not erin, whose own grant admits her.
        let change = db.revoke_account(ANYONE, "uid 7", 101).unwrap();
        assert_eq!(change.ended, 2);
        assert_eq!(alive(&db), [(Role::Operator, None), (Role::Operator, erin)]);
        let audit = db.audits(None, 3).unwrap();
        assert!(
            audit.iter().any(|r| r.actor == "uid 7"
                && r.event.starts_with("uid 7 ended ui session ")
                && r.event.ends_with("(viewer, sub user-9)")),
            "{audit:?}"
        );
    }

    /// A row that does not decode is left out of the listing, not made to fail it, and the
    /// next end of sessions drops it; a browser's sign-out ends its own session alone, even
    /// beside one listed under the same ID.
    #[test]
    fn a_corrupt_row_is_skipped_and_a_sign_out_ends_one_session() {
        let db = Db::open_memory().unwrap();
        let ttl = Duration::from_secs(600);
        let (link, _) = db.create_login(Role::Viewer, ttl, "uid 0", 1000).unwrap();
        let (secret, session) = db.redeem_login(&link, 1000).unwrap().unwrap();
        let twin = format!("{}{}", session.id, "0".repeat(64 - SESSION_ID_LEN));
        let txn = db.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(UI_SESSIONS).unwrap();
            table.insert("corrupt", b"not json".as_slice()).unwrap();
            let row = UiSessionRow {
                role: Role::Viewer,
                issued_by: "uid 0".into(),
                created_at: 1000,
                expires_at: 5000,
                identity: None,
            };
            table
                .insert(twin.as_str(), encode(&row).unwrap().as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
        let listed = db.ui_sessions(1100).unwrap();
        assert_eq!(listed.len(), 2);
        let txn = db.db.begin_write().unwrap();
        txn.open_table(UI_SESSIONS)
            .unwrap()
            .insert(token_key("bad").as_str(), b"{".as_slice())
            .unwrap();
        txn.commit().unwrap();
        assert!(db.ui_session("bad", 1100).unwrap().is_none());
        assert!(listed.iter().all(|s| s.id == session.id));

        assert_eq!(db.end_ui_session(&secret, "uid 0", 1100).unwrap(), 1);
        assert!(db.ui_session(&secret, 1100).unwrap().is_none());
        assert_eq!(db.ui_sessions(1100).unwrap().len(), 1);
        assert_eq!(db.end_ui_session(&secret, "uid 0", 1100).unwrap(), 0);
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(UI_SESSIONS).unwrap();
        assert!(table.get("corrupt").unwrap().is_none());
        assert!(table.get(twin.as_str()).unwrap().is_some());
    }

    #[test]
    fn the_audit_log_pages_back_newest_first() {
        let db = Db::open_memory().unwrap();
        for i in 0..5u64 {
            let node = if i % 2 == 0 { Some("a") } else { Some("b") };
            let txn = db.db.begin_write().unwrap();
            append_audit(&txn, node, "uid 0", &format!("event {i}"), i).unwrap();
            txn.commit().unwrap();
        }
        let events = |rows: Vec<(u64, AuditRow)>| -> Vec<(u64, String)> {
            rows.into_iter().map(|(s, r)| (s, r.event)).collect()
        };
        let first = events(db.audit_page(None, None, 2).unwrap());
        assert_eq!(first, [(4, "event 4".into()), (3, "event 3".into())]);
        let next = events(db.audit_page(None, Some(3), 2).unwrap());
        assert_eq!(next, [(2, "event 2".into()), (1, "event 1".into())]);
        let a = events(db.audit_page(Some("a"), Some(4), 10).unwrap());
        assert_eq!(a, [(2, "event 2".into()), (0, "event 0".into())]);
    }

    #[test]
    fn the_file_is_private_and_held_exclusively() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vk-hub-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("data").join("hub.db");
        let db = Db::open(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert!(Db::open(&path).is_err());
        drop(db);
        assert!(Db::open(&path).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
