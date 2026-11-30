//! Fleet updates advance through the hub, GitLab relays, registries and nodes. Each phase
//! waits for the previous phase's members to return on the target version or newer.
//!
//! The plan freezes the version, releases and enrolled peers, including offline peers.
//! [`step`] is a pure function of the stored plan and current member state. [`crate::rollout::drive`]
//! commits each step with its commands and audit entries so a replacement hub can resume it.
//!
//! The plan records an attempt ID before calling [`crate::update`]. After restart it waits
//! for that attempt or retries with the same ID. The updated hub must pass its trial,
//! install the release and run the target version. After rollback, a compatible hub pauses
//! the plan on its next step.
//!
//! Relays and registries receive operator update commands one at a time in stable order.
//! Verification uses inventory, reports and heartbeats from the current session
//! ([`crate::store::Sessions`]). Peers must run the target version or newer. An updated peer
//! needs a heartbeat after command completion, even after resume. A peer already current
//! needs a heartbeat after phase start. At the target version, a registry that started
//! behind must match the pinned digest if it reports one. Relays must have no newly
//! unhealthy runners.
//!
//! Pending offline relays and registries have [`OFFLINE_WAIT`] from the start of their turn.
//! Before advancing, the hub rechecks the group and waits again for members that no longer
//! qualify. If a member falls behind and its program has no pinned release, the plan pauses.
//!
//! The node rollout takes one canary per hardware profile, then one node at a time. Only
//! nodes behind the target enter the rollout. A failure pauses the plan. A skipped node
//! must return on the target version or newer to count as verified.
//!
//! A node left out of the rollout, already on the target or newer, has [`HEALTH_WAIT`] to
//! report healthy, or [`OFFLINE_WAIT`] while offline. For an updated node or one awaiting dispatch in the current wave, the rollout
//! times the continuous wait for a current-session report, and for an updated node to be ready
//! or drained again. The limit is [`HEALTH_WAIT`] while connected or, for an updated node,
//! [`OFFLINE_WAIT`] while offline.
//!
//! Failed or refused commands pause the plan. Resume adopts unfinished commands and retries
//! failed members. Failed nodes get a new rollout after the current one ends. Abort stops
//! dispatch and leaves installed updates in place. Unanswered relay and registry commands
//! expire, but a delivered command holds other updates until the peer answers, returns on a
//! protocol that can no longer answer it, or stays [`silent`] for [`UPDATE_WAIT`]. Silence also releases an
//! accepted command's hold while the peer stays connected. Paused and aborted plans record the outcomes of
//! node updates already in flight. The hold blocks competing update commands, rollouts and
//! target changes and defers automatic node updates.
//! Pause and abort share the hub update dispatch lock. Once either returns, a recorded
//! attempt can start only if the plan runs again.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vk_hub_proto::{NodeState, Outcome};

use crate::rollout::{NodeStatus, RolloutRow, RolloutState};

/// Latest [`PlanRow`] format this hub supports. Newer plans hold updates and require a newer hub.
pub const FORMAT: u32 = 1;

/// How long a relay or registry command may remain unfinished before the plan pauses.
pub const UPDATE_WAIT: Duration = Duration::from_secs(30 * 60);

/// Maximum age of a recorded hub attempt without a final outcome, checked when idle.
pub const HUB_WAIT: Duration = Duration::from_secs(15 * 60);

/// How long a member updated, or found on the version, may take to be back healthy.
pub const HEALTH_WAIT: Duration = Duration::from_secs(10 * 60);

/// How long a member that is offline when its turn comes is waited for.
pub const OFFLINE_WAIT: Duration = Duration::from_secs(24 * 3600);

/// Why a member in session is not judged on what it reported before.
const NOT_REPORTED: &str = "it has not reported since it reconnected";

/// Keep node failures under fleet-update control. Each failure pauses the rollout.
const ROLLOUT_MAX_FAILURES: u32 = u32::MAX;

/// Stored fleet update. Defaults let this hub read older rows with missing fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRow {
    #[serde(default)]
    pub format: u32,
    pub version: String,
    pub created_at: u64,
    pub created_by: String,
    /// The release installed on each kind of member behind the version.
    pub releases: Releases,
    pub state: PlanState,
    pub phase: Phase,
    /// Relays and registries already current must report a heartbeat after this time.
    pub phase_since: u64,
    pub hub: Member,
    #[serde(default)]
    pub relays: Vec<Member>,
    #[serde(default)]
    pub registries: Vec<Member>,
    #[serde(default)]
    pub nodes: Vec<Member>,
    /// The rollout updating the nodes, once started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout: Option<String>,
}

/// The release, by sha256, each kind of member is updated to; `None` where none is behind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Releases {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vk: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PlanState {
    Running,
    Paused { reason: String },
    Aborted { reason: String },
    Done,
}

impl PlanState {
    pub fn name(&self) -> &'static str {
        match self {
            PlanState::Running => "running",
            PlanState::Paused { .. } => "paused",
            PlanState::Aborted { .. } => "aborted",
            PlanState::Done => "done",
        }
    }
}

/// The phases, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Hub,
    Relays,
    Registries,
    Nodes,
    Done,
}

impl Phase {
    pub const MEMBERS: [Phase; 4] = [Phase::Hub, Phase::Relays, Phase::Registries, Phase::Nodes];

    pub fn name(self) -> &'static str {
        match self {
            Phase::Hub => "hub",
            Phase::Relays => "GitLab relays",
            Phase::Registries => "registries",
            Phase::Nodes => "nodes",
            Phase::Done => "done",
        }
    }

    fn next(self) -> Phase {
        match self {
            Phase::Hub => Phase::Relays,
            Phase::Relays => Phase::Registries,
            Phase::Registries => Phase::Nodes,
            Phase::Nodes | Phase::Done => Phase::Done,
        }
    }
}

/// The hub, a relay, a registry or a node, frozen into a fleet update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub hostname: String,
    /// The version it reported when the fleet update started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub status: MemberStatus,
    /// Timestamp when the member's current wait began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_at: Option<u64>,
    /// Relay runners already unhealthy at plan start are exempt from the health check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unhealthy: Vec<String>,
    /// Relay or registry command completion time. Verification requires a later heartbeat,
    /// even after resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done_at: Option<u64>,
    /// The last relay or registry command issued to it, kept after the plan gives up on it:
    /// a late completion still sets [`Member::done_at`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_command: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MemberStatus {
    Pending,
    /// The peer command ID or the hub's own update attempt ID.
    Updating {
        command: String,
        since: u64,
    },
    /// The member reached the target version and passed its health checks.
    Verified {
        at: u64,
    },
    Failed {
        reason: String,
        at: u64,
        /// Resume adopts this command if it is still live.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
    },
}

impl MemberStatus {
    fn verified(&self) -> bool {
        matches!(self, MemberStatus::Verified { .. })
    }
}

impl PlanRow {
    /// Whether it holds every other update back: running, paused, or aborted with an update of
    /// its own still under way, a timed-out one included.
    pub fn holds(&self) -> bool {
        match self.state {
            PlanState::Running | PlanState::Paused { .. } => true,
            PlanState::Aborted { .. } => self.members().any(|(_, m)| {
                matches!(
                    m.status,
                    MemberStatus::Updating { .. }
                        | MemberStatus::Failed {
                            command: Some(_),
                            ..
                        }
                )
            }),
            PlanState::Done => false,
        }
    }

    /// Every member, with its phase, in order.
    pub fn members(&self) -> impl Iterator<Item = (Phase, &Member)> {
        std::iter::once((Phase::Hub, &self.hub))
            .chain(self.relays.iter().map(|m| (Phase::Relays, m)))
            .chain(self.registries.iter().map(|m| (Phase::Registries, m)))
            .chain(self.nodes.iter().map(|m| (Phase::Nodes, m)))
    }

    /// The members of `phase`.
    pub fn phase_members(&self, phase: Phase) -> &[Member] {
        match phase {
            Phase::Hub => std::slice::from_ref(&self.hub),
            Phase::Relays => &self.relays,
            Phase::Registries => &self.registries,
            Phase::Nodes => &self.nodes,
            Phase::Done => &[],
        }
    }

    fn phase_members_mut(&mut self, phase: Phase) -> &mut [Member] {
        match phase {
            Phase::Hub => std::slice::from_mut(&mut self.hub),
            Phase::Relays => &mut self.relays,
            Phase::Registries => &mut self.registries,
            Phase::Nodes => &mut self.nodes,
            Phase::Done => &mut [],
        }
    }

    /// The release `phase`'s members are updated to.
    pub fn release(&self, phase: Phase) -> Option<&str> {
        match phase {
            Phase::Hub => self.releases.hub.as_deref(),
            Phase::Relays => self.releases.gitlab.as_deref(),
            Phase::Registries => self.releases.registry.as_deref(),
            Phase::Nodes => self.releases.vk.as_deref(),
            Phase::Done => None,
        }
    }

    /// The rollout over `nodes` (`id`, `hostname`, `profile`, version reported) of its `vk`
    /// release: one canary per profile, then one node at a time, without forcing a drain.
    pub fn rollout_row(
        &self,
        nodes: Vec<(String, String, String, Option<String>)>,
        actor: &str,
        now: u64,
    ) -> Option<RolloutRow> {
        let release = self.releases.vk.clone()?;
        let mut versions: HashMap<String, Option<String>> = nodes
            .iter()
            .map(|(id, _, _, vk)| (id.clone(), vk.clone()))
            .collect();
        let mut planned = crate::rollout::plan(
            nodes.into_iter().map(|(id, h, p, _)| (id, h, p)).collect(),
            1,
            true,
        );
        for node in &mut planned {
            node.planned_vk = versions.remove(&node.id).flatten();
        }
        Some(RolloutRow {
            release,
            version: self.version.clone(),
            created_at: now,
            created_by: actor.to_string(),
            batch: 1,
            canary_per_profile: true,
            max_failures: ROLLOUT_MAX_FAILURES,
            node_timeout_secs: crate::rollout::NODE_TIMEOUT_SECS,
            drain_timeout_secs: crate::rollout::DRAIN_TIMEOUT_SECS,
            force: false,
            state: RolloutState::Running,
            failures: 0,
            nodes: planned,
        })
    }
}

/// What the hub knows of itself and its update.
#[derive(Clone, Debug, Default)]
pub struct HubFacts {
    /// The version it runs.
    pub version: String,
    /// The last update asked of it, by ID, and how it ended so far.
    pub last: Option<(String, Option<Outcome>)>,
    /// Whether an update of it is under way.
    pub under_way: bool,
}

/// What the hub knows of a relay or a registry.
#[derive(Clone, Debug, Default)]
pub struct PeerFacts {
    pub connected: bool,
    /// Its version, binary or runners are not of the session it is in: what it runs now is
    /// unknown.
    pub stale: bool,
    pub version: Option<String>,
    /// The sha256 of the binary it runs, when it says.
    pub sha256: Option<String>,
    /// Its live session's latest heartbeat.
    pub heartbeat_at: Option<u64>,
    /// When it last sent an inventory, a heartbeat or a report: a handshake alone says
    /// nothing of an update.
    pub heard_at: Option<u64>,
    /// A relay's runners reported unhealthy.
    pub unhealthy: Vec<String>,
    /// Why it would refuse the fleet update's release, going by what it last reported.
    pub refusal: Option<String>,
    /// The last command the plan issued it ([`Member::last_command`]), while the hub holds it.
    pub command: Option<CommandFacts>,
}

/// What became of a command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandFacts {
    pub outcome: Option<Outcome>,
    pub outcome_at: Option<u64>,
    /// Awaiting delivery, or accepted and awaiting a report or still reported running.
    pub live: bool,
}

/// What the hub knows of a node.
#[derive(Clone, Debug, Default)]
pub struct NodeFacts {
    pub connected: bool,
    pub vk: Option<String>,
    pub vk_sha256: Option<String>,
    pub state: Option<NodeState>,
    /// Its protocol takes no steering, so it reports no state.
    pub monitored_only: bool,
    /// Its inventory or its report is of an earlier session: what it runs now is unknown.
    pub stale: bool,
}

/// What a step of a fleet update looks at: its members, the absent ones removed from the hub.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub hub: HubFacts,
    pub relays: HashMap<String, PeerFacts>,
    pub registries: HashMap<String, PeerFacts>,
    pub nodes: HashMap<String, NodeFacts>,
    /// The fleet update's rollout, while the database holds it.
    pub rollout: Option<RolloutRow>,
}

/// What a step asks of the store and the hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Record a new ID as the hub's update and, once committed, ask for it.
    StartHub,
    /// Retry the attempt the plan recorded before the hub recorded its own update.
    RestartHub { attempt: String },
    /// Issue the update to the relay or registry at `index` of `phase`, and set it updating.
    Issue { phase: Phase, index: usize },
    /// Expire `command` of the relay or registry `member` of `phase`, which the plan no longer
    /// waits for, unless it has accepted it: it is not delivered after.
    Cancel {
        phase: Phase,
        member: String,
        command: String,
    },
    /// Start the rollout of the pending nodes.
    StartRollout,
    /// Pause, resume or abort the rollout.
    SteerRollout(crate::rollout::RolloutAction),
    /// An audit line, of a member or of the fleet update.
    Audit {
        subject: Option<String>,
        event: String,
    },
}

/// What an operator does to a fleet update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Issue nothing more until resumed; updates under way end.
    Pause,
    /// Carry on, retrying the member it paused at.
    Resume,
    /// End it for good; updates under way end.
    Abort,
}

impl Action {
    pub fn done(self) -> &'static str {
        match self {
            Action::Pause => "paused",
            Action::Resume => "resumed",
            Action::Abort => "aborted",
        }
    }
}

/// `MAJOR.MINOR.PATCH` `version` reached `target`: the same or newer.
pub fn reached(version: Option<&str>, target: &str) -> bool {
    version.is_some_and(|v| {
        v == target
            || crate::target::order(v, target).is_some_and(|o| o != std::cmp::Ordering::Less)
    })
}

/// Whether, at `now`, neither a peer's last heartbeat, inventory or report (`heard_at`) nor
/// its last answer to a command (`answered`) is more recent than [`UPDATE_WAIT`]: what keeps
/// a connection open, a handshake included, says nothing of an update.
pub fn silent(heard_at: Option<u64>, answered: Option<u64>, now: u64) -> bool {
    heard_at
        .max(answered)
        .is_none_or(|at| now.saturating_sub(at) > UPDATE_WAIT.as_secs())
}

/// Steer `plan` as `actor` at `now`: the effects, or why it cannot be.
pub fn control(
    plan: &mut PlanRow,
    action: Action,
    actor: &str,
    now: u64,
) -> Result<Vec<Effect>, String> {
    let _ = now;
    let mut effects = Vec::new();
    match (action, &plan.state) {
        (Action::Pause, PlanState::Running) => {
            pause(plan, format!("paused by {actor}"), &mut effects);
        }
        (Action::Resume, PlanState::Paused { .. }) => {
            plan.state = PlanState::Running;
            if plan.phase == Phase::Nodes && plan.rollout.is_some() {
                effects.push(Effect::SteerRollout(crate::rollout::RolloutAction::Resume));
            }
        }
        (Action::Abort, PlanState::Running | PlanState::Paused { .. }) => {
            plan.state = PlanState::Aborted {
                reason: format!("aborted by {actor}"),
            };
            if plan.phase == Phase::Nodes && plan.rollout.is_some() {
                effects.push(Effect::SteerRollout(crate::rollout::RolloutAction::Abort));
            }
            // A command not taken yet is never delivered after; one taken runs to its end.
            for phase in [Phase::Relays, Phase::Registries] {
                for member in plan.phase_members(phase) {
                    if let Some(command) = command_of(&member.status) {
                        effects.push(Effect::Cancel {
                            phase,
                            member: member.id.clone(),
                            command: command.to_string(),
                        });
                    }
                }
            }
        }
        (_, state) => {
            return Err(format!(
                "the fleet update is {}; it cannot be {}",
                state.name(),
                action.done()
            ));
        }
    }
    effects.push(Effect::Audit {
        subject: None,
        event: format!(
            "{actor} {} the fleet update to {}",
            action.done(),
            plan.version
        ),
    });
    Ok(effects)
}

/// The peer command `status` waits for, if any.
pub fn command_of(status: &MemberStatus) -> Option<&str> {
    match status {
        MemberStatus::Updating { command, .. } => Some(command),
        MemberStatus::Failed { command, .. } => command.as_deref(),
        _ => None,
    }
}

/// Pause `plan` for `reason`, its rollout with it.
fn pause(plan: &mut PlanRow, reason: String, effects: &mut Vec<Effect>) {
    if plan.state != PlanState::Running {
        return;
    }
    if plan.phase == Phase::Nodes && plan.rollout.is_some() {
        effects.push(Effect::SteerRollout(crate::rollout::RolloutAction::Pause));
    }
    effects.push(Effect::Audit {
        subject: None,
        event: format!("fleet update to {} paused: {reason}", plan.version),
    });
    plan.state = PlanState::Paused { reason };
}

/// The hub's update could not be started, for `why`: it failed, and the plan pauses.
pub fn hub_did_not_start(plan: &mut PlanRow, why: &str, now: u64) -> Vec<Effect> {
    let mut effects = Vec::new();
    let why = fail(&mut plan.hub, format!("the hub's update: {why}"), None, now);
    effects.push(Effect::Audit {
        subject: None,
        event: format!("fleet update to {}: {why}", plan.version),
    });
    pause(plan, why, &mut effects);
    effects
}

/// Member `index` of `phase` failed for `why` at `now`; the plan pauses.
pub fn member_failed(
    plan: &mut PlanRow,
    phase: Phase,
    index: usize,
    why: &str,
    now: u64,
) -> Vec<Effect> {
    let mut effects = Vec::new();
    let Some(member) = plan.phase_members_mut(phase).get_mut(index) else {
        return effects;
    };
    let subject = member.id.clone();
    let why = fail(member, why.to_string(), None, now);
    effects.push(Effect::Audit {
        subject: Some(subject),
        event: format!("fleet update to {}: {why}", plan.version),
    });
    pause(plan, why, &mut effects);
    effects
}

/// `member`, failed for `reason` at `now`, keeping `command` for a resume to adopt.
fn fail(member: &mut Member, reason: String, command: Option<String>, now: u64) -> String {
    let reason = vk_hub_proto::display_safe(&reason);
    member.status = MemberStatus::Failed {
        reason: reason.clone(),
        at: now,
        command,
    };
    if vk_hub_proto::valid_id(&member.id) {
        format!(
            "{} ({}): {reason}",
            member.hostname,
            crate::rollout::short_id(&member.id)
        )
    } else {
        format!("{}: {reason}", member.hostname)
    }
}

/// Advance `plan` in place from `facts` at `now`, returning the effects for the store. Updates
/// under way are judged whatever its state; only a running one issues or moves on. No member
/// is judged late before `not_before`, as its peers may not have reconnected to a hub that has
/// just started.
pub fn step(plan: &mut PlanRow, facts: &Facts, now: u64, not_before: u64) -> Vec<Effect> {
    let mut effects = Vec::new();
    if plan.format > FORMAT {
        return effects;
    }
    note_done(plan, facts);
    // A failed member in a running plan is eligible for retry after resume.
    if plan.state == PlanState::Running {
        resume_failed(plan, facts, now);
    }
    settle_failed(plan, facts, (now, not_before), &mut effects);
    track_rollout(plan, facts.rollout.as_ref());
    let mut failed = Vec::new();
    judge_hub(plan, &facts.hub, now, not_before, &mut failed, &mut effects);
    for phase in [Phase::Relays, Phase::Registries] {
        let peers = match phase {
            Phase::Relays => &facts.relays,
            _ => &facts.registries,
        };
        let (version, release) = (
            plan.version.clone(),
            plan.release(phase).map(str::to_string),
        );
        for member in plan.phase_members_mut(phase) {
            if let Some(why) = judge_peer(
                member,
                peers.get(&member.id),
                (&version, release.as_deref()),
                now,
                not_before,
                &mut effects,
            ) {
                failed.push(why);
            }
        }
    }
    if let Some(why) = failed.into_iter().next() {
        pause(plan, why, &mut effects);
    }
    if plan.state != PlanState::Running {
        return effects;
    }
    // Each pass moves on through the phases done until one has something under way or waits.
    loop {
        let phase = plan.phase;
        let waiting = match phase {
            Phase::Hub => drive_hub(plan, &facts.hub, now, &mut effects),
            Phase::Relays | Phase::Registries => {
                drive_peers(plan, phase, facts, (now, not_before), &mut effects)
            }
            Phase::Nodes => drive_nodes(plan, facts, (now, not_before), &mut effects),
            Phase::Done => return effects,
        };
        if waiting || plan.state != PlanState::Running {
            return effects;
        }
        let next = phase.next();
        plan.phase = next;
        plan.phase_since = now;
        effects.push(Effect::Audit {
            subject: None,
            event: match next {
                Phase::Done => {
                    plan.state = PlanState::Done;
                    format!(
                        "fleet update to {} done: every member runs it",
                        plan.version
                    )
                }
                _ if phase == Phase::Hub => format!(
                    "fleet update to {}: the hub runs it; updating the {}",
                    plan.version,
                    next.name()
                ),
                _ => format!(
                    "fleet update to {}: all the {} run it; updating the {}",
                    plan.version,
                    phase.name(),
                    next.name()
                ),
            },
        });
    }
}

/// Note when each relay's or registry's last command finished, whatever became of the member
/// since, even one the plan gave up on: a heartbeat from before says nothing of what it runs now.
fn note_done(plan: &mut PlanRow, facts: &Facts) {
    for (phase, peers) in [
        (Phase::Relays, &facts.relays),
        (Phase::Registries, &facts.registries),
    ] {
        for member in plan.phase_members_mut(phase) {
            let Some(c) = peers.get(&member.id).and_then(|p| p.command.as_ref()) else {
                continue;
            };
            if c.outcome == Some(Outcome::Done) {
                let at = c.outcome_at.unwrap_or(0);
                member.done_at = Some(member.done_at.map_or(at, |d| d.max(at)));
            }
        }
    }
}

/// On resume, adopt live commands and retry other failed members. Reset a failed node's
/// turn so its previous rollout failure cannot pause the plan again.
fn resume_failed(plan: &mut PlanRow, facts: &Facts, now: u64) {
    let live = |phase: Phase, id: &str| {
        let peers = match phase {
            Phase::Relays => &facts.relays,
            Phase::Registries => &facts.registries,
            _ => return false,
        };
        peers
            .get(id)
            .and_then(|p| p.command.as_ref())
            .is_some_and(|c| c.live)
    };
    for phase in Phase::MEMBERS {
        for member in plan.phase_members_mut(phase) {
            if let MemberStatus::Failed { command, .. } = &member.status {
                member.status = match command {
                    Some(c) if live(phase, &member.id) => MemberStatus::Updating {
                        command: c.clone(),
                        since: now,
                    },
                    _ => MemberStatus::Pending,
                };
                member.turn_at = (phase == Phase::Nodes).then_some(now);
            }
        }
    }
}

/// Forget the command a failed relay or registry kept once it can no longer run, or, expiring
/// it unless taken, once the peer has been [`silent`] for [`UPDATE_WAIT`], connected or not.
/// Until then, an aborted plan holds every other update back.
fn settle_failed(
    plan: &mut PlanRow,
    facts: &Facts,
    (now, not_before): (u64, u64),
    effects: &mut Vec<Effect>,
) {
    let version = plan.version.clone();
    for (phase, peers) in [
        (Phase::Relays, &facts.relays),
        (Phase::Registries, &facts.registries),
    ] {
        for member in plan.phase_members_mut(phase) {
            let MemberStatus::Failed {
                command: command @ Some(_),
                ..
            } = &mut member.status
            else {
                continue;
            };
            let peer = peers.get(&member.id);
            if !peer
                .and_then(|p| p.command.as_ref())
                .is_some_and(|c| c.live)
            {
                *command = None;
            } else if peer.is_some_and(|p| {
                now >= not_before
                    && silent(
                        p.heard_at,
                        p.command.as_ref().and_then(|c| c.outcome_at),
                        now,
                    )
            }) && let Some(command) = command.take()
            {
                effects.push(Effect::Cancel {
                    phase,
                    member: member.id.clone(),
                    command,
                });
                effects.push(Effect::Audit {
                    subject: Some(member.id.clone()),
                    event: format!(
                        "fleet update to {version}: silent for {} during its update; other \
                         updates no longer wait for it",
                        crate::human_duration(UPDATE_WAIT)
                    ),
                });
            }
        }
    }
}

/// Mirror in-flight rollout commands in the plan so an abort holds competing updates until
/// those commands settle. A failed member is adopted too: a resumed rollout can dispatch it
/// before the next step retries it. A running plan judges a node's end itself
/// ([`drive_nodes`]), the member still updating until then; one paused or aborted takes it as
/// the rollout recorded it, since it may never run again.
pub fn track_rollout(plan: &mut PlanRow, rollout: Option<&RolloutRow>) {
    let rollout = plan.rollout.as_ref().and(rollout);
    let running = plan.state == PlanState::Running;
    for member in &mut plan.nodes {
        let node = rollout.and_then(|r| r.nodes.iter().find(|n| n.id == member.id));
        match (&member.status, node.map(|n| &n.status)) {
            (
                MemberStatus::Pending | MemberStatus::Failed { .. },
                Some(NodeStatus::Updating { command, since, .. }),
            ) => {
                member.status = MemberStatus::Updating {
                    command: command.clone(),
                    since: *since,
                };
            }
            (MemberStatus::Updating { .. }, Some(NodeStatus::Updating { .. })) => {}
            (MemberStatus::Updating { .. }, Some(NodeStatus::Succeeded { at })) if !running => {
                member.status = MemberStatus::Verified { at: *at };
            }
            (MemberStatus::Updating { .. }, Some(NodeStatus::Failed { reason, at, .. }))
                if !running =>
            {
                member.status = MemberStatus::Failed {
                    reason: reason.clone(),
                    at: *at,
                    command: None,
                };
            }
            (
                MemberStatus::Updating { .. },
                Some(NodeStatus::Succeeded { .. } | NodeStatus::Failed { .. }),
            ) => {}
            (MemberStatus::Updating { .. }, _) => member.status = MemberStatus::Pending,
            _ => {}
        }
    }
}

/// Judge the hub's update under way.
fn judge_hub(
    plan: &mut PlanRow,
    hub: &HubFacts,
    now: u64,
    not_before: u64,
    failed: &mut Vec<String>,
    effects: &mut Vec<Effect>,
) {
    let MemberStatus::Updating { command, since } = &plan.hub.status else {
        return;
    };
    let (attempt, since) = (command.clone(), *since);
    let outcome = match &hub.last {
        Some((id, outcome)) if *id == attempt => outcome.clone(),
        // Never recorded by the hub, which asks for it again while running; aborted, it never
        // will.
        _ if matches!(plan.state, PlanState::Aborted { .. }) && !hub.under_way => {
            fail(&mut plan.hub, "aborted before it started".into(), None, now);
            return;
        }
        _ => return,
    };
    let version = plan.version.clone();
    let why = match outcome {
        Some(Outcome::Done) if hub.version == version => {
            plan.hub.status = MemberStatus::Verified { at: now };
            effects.push(Effect::Audit {
                subject: None,
                event: format!("fleet update to {version}: the hub runs vk-hub {version}"),
            });
            return;
        }
        Some(Outcome::Done) => format!("its update was done, yet it runs vk-hub {}", hub.version),
        Some(Outcome::Failed { message }) => message,
        Some(Outcome::Refused { reason }) => format!("refused: {reason}"),
        Some(Outcome::Expired) => "its update expired".to_string(),
        Some(Outcome::Accepted) | None
            if !hub.under_way
                && now >= not_before
                && now.saturating_sub(since) > HUB_WAIT.as_secs() =>
        {
            format!("not updated within {}", crate::human_duration(HUB_WAIT))
        }
        _ => return,
    };
    let why = fail(&mut plan.hub, format!("the hub's update: {why}"), None, now);
    effects.push(Effect::Audit {
        subject: None,
        event: format!("fleet update to {version}: {why}"),
    });
    if plan.state == PlanState::Running {
        failed.push(why);
    }
}

/// Move the hub's phase on: `true` while it waits.
fn drive_hub(plan: &mut PlanRow, hub: &HubFacts, now: u64, effects: &mut Vec<Effect>) -> bool {
    match &plan.hub.status {
        MemberStatus::Verified { .. } => false,
        MemberStatus::Pending if reached(Some(&hub.version), &plan.version) => {
            plan.hub.status = MemberStatus::Verified { at: now };
            false
        }
        // Current when the plan started, it runs an older binary now.
        MemberStatus::Pending if plan.releases.hub.is_none() => {
            let why = fail(
                &mut plan.hub,
                format!(
                    "it runs vk-hub {}, behind {}, and the fleet update holds no release for it",
                    hub.version, plan.version
                ),
                None,
                now,
            );
            pause(plan, why, effects);
            true
        }
        MemberStatus::Pending => {
            // The store records the new update's ID with it.
            effects.push(Effect::StartHub);
            true
        }
        MemberStatus::Updating { command, .. } => {
            let recorded = hub.last.as_ref().is_some_and(|(id, _)| id == command);
            if !recorded && !hub.under_way {
                effects.push(Effect::RestartHub {
                    attempt: command.clone(),
                });
            }
            true
        }
        MemberStatus::Failed { .. } => true,
    }
}

/// Judge the update of relay or registry `member` from `peer` (`None`: removed), at
/// `(version, release)`; why it failed, newly.
fn judge_peer(
    member: &mut Member,
    peer: Option<&PeerFacts>,
    (version, release): (&str, Option<&str>),
    now: u64,
    not_before: u64,
    effects: &mut Vec<Effect>,
) -> Option<String> {
    let MemberStatus::Updating { command, since } = &member.status else {
        return None;
    };
    let (command, since) = (command.clone(), *since);
    let Some(peer) = peer else {
        let why = fail(member, "removed from the hub".into(), None, now);
        return Some(why);
    };
    let c = peer.command.clone().unwrap_or_default();
    let why = match &c.outcome {
        _ if peer.command.is_none() => "its update command is gone".to_string(),
        Some(Outcome::Done) => match unhealthy(member, peer, version, release, c.outcome_at) {
            None => {
                member.status = MemberStatus::Verified { at: now };
                effects.push(Effect::Audit {
                    subject: Some(member.id.clone()),
                    event: format!(
                        "fleet update: verified at {version} or newer (command {command})"
                    ),
                });
                return None;
            }
            Some(why)
                if now >= not_before
                    && now.saturating_sub(c.outcome_at.unwrap_or(since))
                        > HEALTH_WAIT.as_secs() =>
            {
                format!(
                    "updated, but not back within {}: {why}",
                    crate::human_duration(HEALTH_WAIT)
                )
            }
            Some(_) => return None,
        },
        Some(Outcome::Failed { message }) => format!("its update failed: {message}"),
        Some(Outcome::Refused { reason }) => format!("it refused its update: {reason}"),
        // Past its expiry, or called off by an abort, before the peer took it.
        Some(Outcome::Expired) | None if !c.live => {
            "its update expired before it took it".to_string()
        }
        Some(Outcome::Accepted) | None
            if now >= not_before && now.saturating_sub(since) > UPDATE_WAIT.as_secs() =>
        {
            format!("not updated within {}", crate::human_duration(UPDATE_WAIT))
        }
        _ => return None,
    };
    let keep = c.live.then_some(command);
    let why = fail(member, why, keep, now);
    effects.push(Effect::Audit {
        subject: Some(member.id.clone()),
        event: format!("fleet update to {version}: {why}"),
    });
    Some(why)
}

/// Why `peer` does not show `member` running `version` (the binary `release`, when it says)
/// and back since `since`: in session, with a heartbeat since, and no runner newly unhealthy.
fn unhealthy(
    member: &Member,
    peer: &PeerFacts,
    version: &str,
    release: Option<&str>,
    since: Option<u64>,
) -> Option<String> {
    if !peer.connected {
        return Some("offline".into());
    }
    if peer.stale {
        return Some(NOT_REPORTED.into());
    }
    if peer.version.as_deref() != Some(version) && !reached(peer.version.as_deref(), version) {
        return Some(format!(
            "it runs {}",
            peer.version.as_deref().unwrap_or("an unreported version")
        ));
    }
    if let (Some(sha), Some(release)) = (&peer.sha256, release)
        && peer.version.as_deref() == Some(version)
        && sha != release
    {
        return Some(format!(
            "it runs another build of {version} ({})",
            crate::store::short(sha)
        ));
    }
    if peer
        .heartbeat_at
        .is_none_or(|at| since.is_some_and(|s| at <= s))
    {
        return Some("no heartbeat since".into());
    }
    let new: Vec<&str> = peer
        .unhealthy
        .iter()
        .filter(|r| !member.unhealthy.contains(r))
        .map(String::as_str)
        .collect();
    if !new.is_empty() {
        return Some(format!("unhealthy runner(s): {}", new.join(", ")));
    }
    None
}

/// Move the relays' or registries' phase on, one member at a time: `true` while it waits.
/// Before the next phase starts, every member must still be enrolled, in session, on the
/// version and healthy; one that is not is waited for again.
fn drive_peers(
    plan: &mut PlanRow,
    phase: Phase,
    facts: &Facts,
    (now, not_before): (u64, u64),
    effects: &mut Vec<Effect>,
) -> bool {
    let peers = match phase {
        Phase::Relays => &facts.relays,
        _ => &facts.registries,
    };
    let (version, release, since) = (
        plan.version.clone(),
        plan.release(phase).map(str::to_string),
        plan.phase_since,
    );
    // Only a member that started behind must run the release itself: one already on the
    // version keeps its build.
    let expected = |m: &Member| {
        release
            .as_deref()
            .filter(|_| !reached(m.from.as_deref(), &version))
    };
    let mut paused = None;
    let mut waiting = false;
    for (index, member) in plan.phase_members_mut(phase).iter_mut().enumerate() {
        match &member.status {
            MemberStatus::Verified { .. } => continue,
            MemberStatus::Updating { .. } | MemberStatus::Failed { .. } => {
                waiting = true;
                break;
            }
            MemberStatus::Pending => {}
        }
        let turn = *member.turn_at.get_or_insert(now);
        let late = |wait: Duration| now >= not_before && now.saturating_sub(turn) > wait.as_secs();
        let Some(peer) = peers.get(&member.id) else {
            paused = Some(fail(member, "removed from the hub".into(), None, now));
            break;
        };
        if !peer.connected {
            if late(OFFLINE_WAIT) {
                paused = Some(fail(
                    member,
                    format!("offline for {}", crate::human_duration(OFFLINE_WAIT)),
                    None,
                    now,
                ));
            }
            waiting = true;
            break;
        }
        // What it runs is not known before it reports it in this session.
        if peer.stale {
            if late(HEALTH_WAIT) {
                let why = format!(
                    "not back within {}: {NOT_REPORTED}",
                    crate::human_duration(HEALTH_WAIT)
                );
                paused = Some(fail(member, why, None, now));
            }
            waiting = true;
            break;
        }
        if reached(peer.version.as_deref(), &version) {
            let since = since.max(member.done_at.unwrap_or(0));
            match unhealthy(member, peer, &version, expected(member), Some(since)) {
                None => {
                    member.status = MemberStatus::Verified { at: now };
                    effects.push(Effect::Audit {
                        subject: Some(member.id.clone()),
                        event: format!(
                            "fleet update: runs {} already",
                            peer.version.as_deref().unwrap_or(&version)
                        ),
                    });
                    continue;
                }
                Some(why) if late(HEALTH_WAIT) => {
                    paused = Some(fail(member, why, None, now));
                }
                Some(_) => {}
            }
            waiting = true;
            break;
        }
        if let Some(why) = &peer.refusal {
            paused = Some(fail(member, why.clone(), None, now));
            waiting = true;
            break;
        }
        if release.is_none() {
            paused = Some(fail(
                member,
                format!("behind {version}, and the fleet update holds no release for it"),
                None,
                now,
            ));
            waiting = true;
            break;
        }
        // The store sets it updating once it has the command's ID.
        effects.push(Effect::Issue { phase, index });
        waiting = true;
        break;
    }
    if let Some(why) = paused {
        pause(plan, why, effects);
        return true;
    }
    if waiting {
        return true;
    }
    for member in plan.phase_members_mut(phase) {
        let why = match peers.get(&member.id) {
            None => "removed from the hub".to_string(),
            // A command that finished after the member was verified needs a heartbeat after it.
            Some(peer) => {
                let since = member.done_at;
                match unhealthy(member, peer, &version, expected(member), since) {
                    None => continue,
                    Some(why) => why,
                }
            }
        };
        again(member, &why, &version, effects);
        waiting = true;
    }
    waiting
}

/// Wait again for verified `member`, no longer back for `why`, from its next turn.
fn again(member: &mut Member, why: &str, version: &str, effects: &mut Vec<Effect>) {
    member.status = MemberStatus::Pending;
    member.turn_at = None;
    effects.push(Effect::Audit {
        subject: Some(member.id.clone()),
        event: format!(
            "fleet update to {version}: {}; waiting for it again",
            vk_hub_proto::display_safe(why)
        ),
    });
}

/// Move the nodes' phase on: `true` while it waits. A node is back once in session, ready or
/// drained (one monitored only reports no state), on the version and, if it started behind
/// and reports a digest of the version, running the release itself.
fn drive_nodes(
    plan: &mut PlanRow,
    facts: &Facts,
    (now, not_before): (u64, u64),
    effects: &mut Vec<Effect>,
) -> bool {
    let version = plan.version.clone();
    let release = plan.releases.vk.clone();
    let behind: std::collections::HashSet<String> = plan
        .nodes
        .iter()
        .filter(|m| !reached(m.from.as_deref(), &version))
        .map(|m| m.id.clone())
        .collect();
    let runs = |id: &str, n: &NodeFacts| match (&n.vk_sha256, &release) {
        (Some(sha), Some(release))
            if behind.contains(id) && n.vk.as_deref() == Some(version.as_str()) =>
        {
            sha == release
        }
        _ => reached(n.vk.as_deref(), &version),
    };
    let ready = |n: &NodeFacts| {
        n.monitored_only || matches!(n.state, Some(NodeState::Ready | NodeState::Drained))
    };
    let on = |id: &str| {
        facts
            .nodes
            .get(id)
            .is_some_and(|n| n.connected && !n.stale && ready(n) && runs(id, n))
    };
    let mut paused = None;
    match (&plan.rollout, &facts.rollout) {
        (Some(_), None) => {
            paused = Some("its node rollout is gone".to_string());
            plan.rollout = None;
        }
        (Some(id), Some(rollout)) => {
            let short = crate::rollout::short_id(id).to_string();
            let ended = !rollout.state.active();
            for node in &rollout.nodes {
                let Some(member) = plan.nodes.iter_mut().find(|m| m.id == node.id) else {
                    continue;
                };
                if member.status.verified() || is_failed(member) {
                    continue;
                }
                // A failure from before a resume gave the node its turn again: what the
                // rollout leaves of it is taken up by another.
                let before_turn = |at: u64| member.turn_at.is_some_and(|turn| at <= turn);
                match &node.status {
                    NodeStatus::Succeeded { .. } | NodeStatus::Skipped { .. } if on(&node.id) => {
                        member.status = MemberStatus::Verified { at: now };
                    }
                    NodeStatus::Failed { reason, at, .. } if !before_turn(*at) => {
                        let why = fail(member, reason.clone(), None, now);
                        paused.get_or_insert(why);
                    }
                    NodeStatus::Skipped { reason } if ended => {
                        let why = fail(member, format!("skipped: {reason}"), None, now);
                        paused.get_or_insert(why);
                    }
                    NodeStatus::Succeeded { .. } if ended => {
                        let why = fail(member, "updated, but not back".into(), None, now);
                        paused.get_or_insert(why);
                    }
                    _ => {}
                }
            }
            match &rollout.state {
                RolloutState::Running => {}
                RolloutState::Paused { reason } => {
                    paused.get_or_insert(format!("rollout {short} paused: {reason}"));
                }
                RolloutState::Aborted { reason } => {
                    paused.get_or_insert(format!("rollout {short} aborted: {reason}"));
                }
                RolloutState::Done => {}
            }
            let stragglers = rollout
                .nodes
                .iter()
                .any(|n| matches!(n.status, NodeStatus::Updating { .. }));
            if ended && !stragglers {
                // Over: what it left is waited for, or updated by another.
                plan.rollout = None;
            }
        }
        (None, _) => {}
    }
    if let Some(why) = paused {
        pause(plan, why, effects);
        return true;
    }
    let rolling = facts.rollout.as_ref().filter(|_| plan.rollout.is_some());
    let wave = rolling.and_then(crate::rollout::current_wave);
    let mut pending = false;
    for member in &mut plan.nodes {
        if let Some(node) = rolling.and_then(|r| r.nodes.iter().find(|n| n.id == member.id)) {
            if let Some(why) = rollout_wait(member, node, wave, facts, (now, not_before)) {
                paused.get_or_insert(why);
            }
            continue;
        }
        if member.status.verified() {
            continue;
        }
        let Some(n) = facts.nodes.get(&member.id) else {
            paused.get_or_insert(fail(member, "removed from the hub".into(), None, now));
            continue;
        };
        if on(&member.id) {
            member.status = MemberStatus::Verified { at: now };
            continue;
        }
        if !reached(n.vk.as_deref(), &version) {
            if release.is_none() {
                // Every node was current when the plan started; this one is no longer.
                let why = format!("behind {version}, and the fleet update holds no release for it");
                paused.get_or_insert(fail(member, why, None, now));
                continue;
            }
            member.status = MemberStatus::Pending;
            pending = true;
            continue;
        }
        // On the version, yet not back.
        let turn = *member.turn_at.get_or_insert(now);
        let late = |wait: Duration| now >= not_before && now.saturating_sub(turn) > wait.as_secs();
        let why = if !n.connected {
            late(OFFLINE_WAIT)
                .then(|| format!("offline for {}", crate::human_duration(OFFLINE_WAIT)))
        } else if n.stale {
            late(HEALTH_WAIT).then(|| {
                format!(
                    "not back within {}: {NOT_REPORTED}",
                    crate::human_duration(HEALTH_WAIT)
                )
            })
        } else if !ready(n) {
            late(HEALTH_WAIT).then(|| {
                format!(
                    "not ready within {}: it is {}",
                    crate::human_duration(HEALTH_WAIT),
                    n.state
                        .map_or("in no state it reported", crate::store::state_name)
                )
            })
        } else {
            late(HEALTH_WAIT).then(|| format!("it runs another build of {version}"))
        };
        if let Some(why) = why {
            paused.get_or_insert(fail(member, why, None, now));
        }
    }
    if let Some(why) = paused {
        pause(plan, why, effects);
        return true;
    }
    if plan.rollout.is_some() {
        return true;
    }
    if pending {
        effects.push(Effect::StartRollout);
        return true;
    }
    // Recheck every node before completing the plan: one no longer back is waited for again.
    let mut waiting = false;
    for member in &mut plan.nodes {
        if on(&member.id) {
            continue;
        }
        waiting = true;
        if member.status.verified() {
            let why = match facts.nodes.get(&member.id) {
                None => "removed from the hub",
                Some(n) if !n.connected => "offline",
                _ => "not back",
            };
            again(member, why, &version, effects);
        }
    }
    waiting
}

/// Return a new timeout for a node awaiting dispatch in the current wave or already updated.
/// Measure from the start of the continuous wait. A connected node with stale reports, or an
/// updated one neither ready nor drained, has [`HEALTH_WAIT`]. An updated node that is offline
/// has [`OFFLINE_WAIT`]. The rollout handles in-flight commands and other nodes.
fn rollout_wait(
    member: &mut Member,
    node: &crate::rollout::RolloutNode,
    wave: Option<u32>,
    facts: &Facts,
    (now, not_before): (u64, u64),
) -> Option<String> {
    let blocks = match node.status {
        NodeStatus::Pending => Some(node.wave) == wave,
        NodeStatus::Succeeded { .. } => true,
        _ => return None,
    };
    if is_failed(member) {
        return None;
    }
    let n = facts.nodes.get(&member.id)?;
    let (wait, why) = match () {
        () if blocks && n.connected && n.stale => (
            HEALTH_WAIT,
            format!(
                "not back within {}: {NOT_REPORTED}",
                crate::human_duration(HEALTH_WAIT)
            ),
        ),
        () if blocks && !n.connected && matches!(node.status, NodeStatus::Succeeded { .. }) => (
            OFFLINE_WAIT,
            format!("offline for {}", crate::human_duration(OFFLINE_WAIT)),
        ),
        // The rollout holds its next wave for an updated node draining or in maintenance.
        () if matches!(node.status, NodeStatus::Succeeded { .. })
            && n.connected
            && !n.monitored_only
            && !matches!(n.state, Some(NodeState::Ready | NodeState::Drained)) =>
        {
            (
                HEALTH_WAIT,
                format!(
                    "not ready within {}: it is {}",
                    crate::human_duration(HEALTH_WAIT),
                    n.state
                        .map_or("in no state it reported", crate::store::state_name)
                ),
            )
        }
        // Not waited on: a wait to come starts afresh.
        () => {
            member.turn_at = None;
            return None;
        }
    };
    let turn = *member.turn_at.get_or_insert(now);
    (now >= not_before && now.saturating_sub(turn) > wait.as_secs())
        .then(|| fail(member, why, None, now))
}

fn is_failed(m: &Member) -> bool {
    matches!(m.status, MemberStatus::Failed { .. })
}

mod plan;

pub use plan::{
    Candidate, FleetUpdate, Preview, Summary, advance, current, line, list, preview, render,
    render_preview, start, steer,
};

#[cfg(test)]
mod tests;
