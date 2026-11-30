//! What a fleet update would do, before it starts, and the hub's side of driving one.

use std::sync::Arc;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{FORMAT, HubFacts, Member, MemberStatus, Phase, PlanRow, PlanState, Releases, reached};
use crate::server::{Hub, Reach};
use crate::store::{Program, Release};

/// What a fleet update to the newest version the hub holds would do, as it would be frozen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    /// The newest `MAJOR.MINOR.PATCH` version of any release held; `None` with none.
    pub version: Option<String>,
    /// The release of each program it would install.
    pub releases: Releases,
    pub hub: Candidate,
    pub relays: Vec<Candidate>,
    pub registries: Vec<Candidate>,
    pub nodes: Vec<Candidate>,
    /// Why it cannot start.
    pub blockers: Vec<String>,
    /// What an operator confirms: the version, the releases and the members, digested.
    pub fingerprint: String,
}

/// A member as a fleet update would freeze it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub hostname: String,
    pub version: Option<String>,
    pub connected: bool,
    /// Whether the reported version is older than or incomparable with the target.
    pub behind: bool,
    /// A relay's runners unhealthy now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unhealthy: Vec<String>,
}

impl Candidate {
    /// Whether it has reported no version: neither behind nor up to date.
    pub fn unknown(&self) -> bool {
        self.version.is_none()
    }
}

impl Preview {
    /// Number of members reporting an older or incomparable version.
    pub fn behind(&self) -> usize {
        self.members().filter(|(_, c)| c.behind).count()
    }

    /// How many members have reported no version.
    pub fn unknown(&self) -> usize {
        self.members().filter(|(_, c)| c.unknown()).count()
    }

    /// Every member, with its phase, in order.
    pub fn members(&self) -> impl Iterator<Item = (Phase, &Candidate)> {
        std::iter::once((Phase::Hub, &self.hub))
            .chain(self.relays.iter().map(|c| (Phase::Relays, c)))
            .chain(self.registries.iter().map(|c| (Phase::Registries, c)))
            .chain(self.nodes.iter().map(|c| (Phase::Nodes, c)))
    }
}

/// The releases held of `program` at `version`.
fn held<'a>(releases: &'a [Release], program: Program, version: &str) -> Vec<&'a Release> {
    releases
        .iter()
        .filter(|r| r.row.is(program) && r.row.version == version)
        .collect()
}

/// What a fleet update to the newest version held would do now.
pub fn preview(hub: &Hub) -> Result<Preview> {
    let releases = hub.db.releases()?;
    let version = releases
        .iter()
        .map(|r| r.row.version.as_str())
        .filter(|v| crate::target::orderable(v))
        .max_by(|a, b| crate::target::order(a, b).unwrap_or(std::cmp::Ordering::Equal))
        .map(str::to_string);
    let mut p = Preview::default();
    let own = env!("CARGO_PKG_VERSION");
    p.hub = Candidate {
        id: "hub".into(),
        hostname: "this hub".into(),
        version: Some(own.into()),
        connected: true,
        ..Candidate::default()
    };
    let relays = hub.db.relays()?;
    let registries = hub.db.registries()?;
    let nodes = hub.db.nodes()?;
    let connected = |id: &str| hub.reach(id) == Reach::Connected;
    for (id, row) in &relays {
        p.relays.push(Candidate {
            id: id.clone(),
            hostname: vk_hub_proto::display_safe(&row.hostname),
            version: row.inventory.as_ref().map(|i| i.version.clone()),
            connected: connected(id),
            unhealthy: crate::store::relay_unhealthy(row),
            ..Candidate::default()
        });
    }
    for (id, row) in &registries {
        p.registries.push(Candidate {
            id: id.clone(),
            hostname: vk_hub_proto::display_safe(&row.hostname),
            version: row.inventory.as_ref().map(|i| i.version.clone()),
            connected: connected(id),
            ..Candidate::default()
        });
    }
    for (id, row) in &nodes {
        p.nodes.push(Candidate {
            id: id.clone(),
            hostname: vk_hub_proto::display_safe(&row.hostname),
            version: row.inventory.as_ref().map(|i| i.versions.vk.clone()),
            connected: connected(id),
            ..Candidate::default()
        });
    }
    // Stable, so that a fleet update takes relays and registries in the same order every time.
    for list in [&mut p.relays, &mut p.registries, &mut p.nodes] {
        list.sort_by(|a, b| (&a.hostname, &a.id).cmp(&(&b.hostname, &b.id)));
    }
    let Some(x) = version else {
        return Ok(p);
    };
    p.version = Some(x.clone());
    for c in std::iter::once(&mut p.hub)
        .chain(&mut p.relays)
        .chain(&mut p.registries)
        .chain(&mut p.nodes)
    {
        c.behind = c.version.is_some() && !reached(c.version.as_deref(), &x);
    }
    let mut blockers = Vec::new();
    // The release of `program` for the members behind, if they are.
    let mut pick = |program: Program, behind: bool| -> Option<Release> {
        if !behind {
            return None;
        }
        match held(&releases, program, &x).as_slice() {
            [] => {
                blockers.push(format!("the hub holds no {program} {x}"));
                None
            }
            [one] => Some((*one).clone()),
            many => {
                blockers.push(format!(
                    "the hub holds {} builds of {program} {x}; remove all but one",
                    many.len()
                ));
                None
            }
        }
    };
    let hub_release = pick(Program::Hub, p.hub.behind);
    let gitlab = pick(Program::Gitlab, p.relays.iter().any(|c| c.behind));
    let registry = pick(Program::Registry, p.registries.iter().any(|c| c.behind));
    let vk = pick(Program::Vk, p.nodes.iter().any(|c| c.behind));
    if let Some(r) = &hub_release
        && let Err(e) = crate::update::check_policy(hub, r)
    {
        blockers.push(format!("the hub: {e:#}"));
    }
    for c in p.relays.iter().filter(|c| c.behind || c.unknown()) {
        let Some((_, row)) = relays.iter().find(|(id, _)| *id == c.id) else {
            continue;
        };
        if row.inventory.is_none() {
            blockers.push(format!("relay {} has not reported its version", c.hostname));
        } else if let Some(v) = row.protocol.filter(|v| *v < vk_hub_proto::gitlab::UPDATES) {
            blockers.push(format!(
                "relay {} speaks relay protocol version {v}, which takes no update: update it \
                 by hand",
                c.hostname
            ));
        } else if let Some(why) = gitlab
            .as_ref()
            .and_then(|r| crate::relays::update_refusal(row, r))
        {
            blockers.push(why);
        }
    }
    for c in p.registries.iter().filter(|c| c.behind || c.unknown()) {
        let Some((_, row)) = registries.iter().find(|(id, _)| *id == c.id) else {
            continue;
        };
        if row.inventory.is_none() {
            blockers.push(format!(
                "registry {} has not reported its version",
                c.hostname
            ));
        } else if let Some(why) = registry
            .as_ref()
            .and_then(|r| crate::registries::update_refusal(row, r))
        {
            blockers.push(why);
        }
    }
    for c in p.nodes.iter().filter(|c| c.behind || c.unknown()) {
        let Some((_, row)) = nodes.iter().find(|(id, _)| *id == c.id) else {
            continue;
        };
        let facts = crate::rollout::Facts::of(row);
        let why = match (row.protocol, c.version.as_deref()) {
            _ if c.unknown() => Some("it has not reported its version".to_string()),
            (Some(v), _) if v < vk_hub_proto::STEERING => Some(crate::rollout::monitoring_only(v)),
            // The node refuses an update it cannot order against its own version.
            (_, Some(own)) if !crate::target::orderable(own) => Some(format!(
                "its vk {own} cannot be ordered against {x}, so it would refuse the update; \
                 install a release on it by hand"
            )),
            _ => crate::rollout::ineligible(&facts, false)
                .map(str::to_string)
                .or_else(|| {
                    let keys = row.report.as_ref().and_then(|r| r.release_keys.as_ref())?;
                    let vk = vk.as_ref()?;
                    crate::target::keys_refuse(
                        keys,
                        &vk.sha256,
                        &vk.row.version,
                        vk.row.signature.as_deref(),
                    )
                }),
        };
        if let Some(why) = why {
            blockers.push(format!(
                "node {} ({}): {why}",
                c.hostname,
                crate::rollout::short_id(&c.id)
            ));
        }
    }
    blockers.extend(conflicts(hub)?);
    p.releases = Releases {
        hub: hub_release.map(|r| r.sha256),
        gitlab: gitlab.map(|r| r.sha256),
        registry: registry.map(|r| r.sha256),
        vk: vk.map(|r| r.sha256),
    };
    p.blockers = blockers;
    p.fingerprint = fingerprint(&p);
    Ok(p)
}

/// The updates under way that a fleet update would race.
fn conflicts(hub: &Hub) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Some((id, row)) = hub.db.fleet_update_holding()? {
        out.push(format!(
            "fleet update {} to {} is {}",
            crate::rollout::short_id(&id),
            row.version,
            row.state.name()
        ));
    }
    if hub.self_update.get().is_some_and(|u| u.under_way()) {
        out.push("an update of the hub is under way".into());
    }
    for (id, row) in hub.db.rollouts()? {
        if row.state.active() {
            out.push(format!(
                "rollout {} is {}",
                crate::rollout::short_id(&id),
                row.state.name()
            ));
        }
    }
    out.extend(hub.db.updates_under_way(crate::now_secs())?);
    Ok(out)
}

/// What an operator confirms of `p`: its version, releases and members.
fn fingerprint(p: &Preview) -> String {
    let mut h = Sha256::new();
    h.update(p.version.as_deref().unwrap_or_default());
    let r = &p.releases;
    for sha in [&r.hub, &r.gitlab, &r.registry, &r.vk] {
        h.update(b"\0");
        h.update(sha.as_deref().unwrap_or_default());
    }
    for (phase, c) in p.members() {
        h.update(b"\0");
        h.update(phase.name());
        h.update(&c.id);
        h.update(c.version.as_deref().unwrap_or_default());
    }
    vk_hub_proto::to_hex(&h.finalize()[..8])
}

/// A started fleet update, as `vk-hub fleet-update` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetUpdate {
    pub id: String,
    #[serde(flatten)]
    pub row: PlanRow,
    /// Members left out of `row` to fit a reply ([`FleetUpdate::fit`]), counted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<Omitted>,
}

/// How many members of `phase` with `status` a reply left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Omitted {
    pub phase: Phase,
    pub status: String,
    pub count: usize,
}

impl FleetUpdate {
    pub fn new(id: String, row: PlanRow) -> FleetUpdate {
        FleetUpdate {
            id,
            row,
            omitted: Vec::new(),
        }
    }

    /// `self` in at most `budget` bytes of JSON: past it, relays, registries and nodes are
    /// left out, verified then pending ones first, and counted in `omitted` instead.
    pub fn fit(mut self, budget: usize) -> FleetUpdate {
        fn len<T: Serialize>(v: &T) -> usize {
            serde_json::to_vec(v).map_or(usize::MAX, |j| j.len())
        }
        if len(&self) <= budget {
            return self;
        }
        let phases = [Phase::Relays, Phase::Registries, Phase::Nodes];
        let mut lists = [
            std::mem::take(&mut self.row.relays),
            std::mem::take(&mut self.row.registries),
            std::mem::take(&mut self.row.nodes),
        ];
        // Room for the counts: at most one per phase and status.
        let mut room = budget.saturating_sub(len(&self).saturating_add(4096));
        let rank = |m: &Member| match m.status {
            MemberStatus::Failed { .. } => 0,
            MemberStatus::Updating { .. } => 1,
            MemberStatus::Pending => 2,
            MemberStatus::Verified { .. } => 3,
        };
        let mut order: Vec<(usize, usize)> = lists
            .iter()
            .enumerate()
            .flat_map(|(l, ms)| (0..ms.len()).map(move |i| (l, i)))
            .collect();
        order.sort_by_key(|&(l, i)| (rank(&lists[l][i]), l, i));
        let mut keep = lists.each_ref().map(|ms| vec![false; ms.len()]);
        for (l, i) in order {
            let size = len(&lists[l][i]).saturating_add(1);
            if size > room {
                break;
            }
            room -= size;
            keep[l][i] = true;
        }
        let mut counts = std::collections::BTreeMap::<(Phase, &str), usize>::new();
        for (l, members) in lists.iter_mut().enumerate() {
            let mut kept = keep[l].iter();
            members.retain(|m| {
                let k = kept.next().copied().unwrap_or(false);
                if !k {
                    *counts
                        .entry((phases[l], status_name(&m.status)))
                        .or_default() += 1;
                }
                k
            });
        }
        let [relays, registries, nodes] = lists;
        (self.row.relays, self.row.registries, self.row.nodes) = (relays, registries, nodes);
        self.omitted = counts
            .into_iter()
            .map(|((phase, status), count)| Omitted {
                phase,
                status: status.to_string(),
                count,
            })
            .collect();
        self
    }
}

fn status_name(s: &MemberStatus) -> &'static str {
    match s {
        MemberStatus::Pending => "pending",
        MemberStatus::Updating { .. } => "updating",
        MemberStatus::Verified { .. } => "verified",
        MemberStatus::Failed { .. } => "failed",
    }
}

/// Start a fleet update to `version` as `actor`, refused unless what [`preview`] shows now
/// is that version, can start, and — given `fingerprint` — is what an operator confirmed.
pub fn start(
    hub: &Hub,
    actor: &str,
    version: &str,
    fingerprint: Option<&str>,
) -> Result<FleetUpdate> {
    let p = preview(hub)?;
    let Some(x) = p.version.as_deref() else {
        bail!("the hub holds no release to update to");
    };
    if x != version {
        bail!("the newest version the hub holds is {x}, not {version}");
    }
    if fingerprint.is_some_and(|f| f != p.fingerprint) {
        bail!("what the update would do changed since it was shown; look again");
    }
    if let Some(why) = p.blockers.first() {
        bail!("{why}");
    }
    if p.behind() + p.unknown() == 0 {
        bail!("everything runs {version} or newer already");
    }
    let now = crate::now_secs();
    let member = |c: &super::plan::Candidate| Member {
        id: c.id.clone(),
        hostname: c.hostname.clone(),
        from: c.version.clone(),
        status: MemberStatus::Pending,
        turn_at: None,
        unhealthy: c.unhealthy.clone(),
        done_at: None,
        last_command: None,
    };
    let row = PlanRow {
        format: FORMAT,
        version: version.to_string(),
        created_at: now,
        created_by: actor.to_string(),
        releases: p.releases.clone(),
        state: PlanState::Running,
        phase: Phase::Hub,
        phase_since: now,
        hub: member(&p.hub),
        relays: p.relays.iter().map(member).collect(),
        registries: p.registries.iter().map(member).collect(),
        nodes: p.nodes.iter().map(member).collect(),
        rollout: None,
    };
    let id = crate::random_hex(vk_hub_proto::ID_BYTES)?;
    hub.db.create_fleet_update(&id, &row, actor, || {
        // Read again inside the write: an update of the hub started meanwhile would race it.
        if hub.self_update.get().is_some_and(|u| u.under_way()) {
            bail!("an update of the hub is under way");
        }
        Ok(())
    })?;
    eprintln!(
        "vk-hub: {actor} started fleet update {} to {version}",
        crate::rollout::short_id(&id)
    );
    hub.touch();
    Ok(FleetUpdate::new(id, row))
}

/// A fleet update without its members, as `vk-hub fleet-update list` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    pub version: String,
    pub state: PlanState,
    pub phase: Phase,
    pub created_at: u64,
    pub created_by: String,
}

impl Summary {
    pub fn of(f: &FleetUpdate) -> Summary {
        Summary {
            id: f.id.clone(),
            version: f.row.version.clone(),
            state: f.row.state.clone(),
            phase: f.row.phase,
            created_at: f.row.created_at,
            created_by: f.row.created_by.clone(),
        }
    }
}

/// Every fleet update, summarized: the one under way first, then newest first.
pub fn list(hub: &Hub) -> Result<Vec<Summary>> {
    Ok(hub
        .db
        .fleet_updates()?
        .into_iter()
        .map(|(id, row)| Summary::of(&FleetUpdate::new(id, row)))
        .collect())
}

/// The fleet update under way, or else the latest, whole.
pub fn current(hub: &Hub) -> Result<Option<FleetUpdate>> {
    Ok(hub
        .db
        .fleet_updates()?
        .into_iter()
        .next()
        .map(|(id, row)| FleetUpdate::new(id, row)))
}

/// Pause, resume or abort the fleet update whose ID starts with `id` (with `None`, the one
/// under way, or else the latest), as `actor`.
pub fn steer(
    hub: &Hub,
    actor: &str,
    id: Option<&str>,
    action: super::Action,
) -> Result<FleetUpdate> {
    let all = hub.db.fleet_updates()?;
    let found = match id {
        None => all.into_iter().next(),
        Some(prefix) => {
            crate::rollout::check_prefix(prefix)?;
            let mut found = all.into_iter().filter(|(id, _)| id.starts_with(prefix));
            let first = found.next();
            if first.is_some() && found.next().is_some() {
                bail!("{prefix} names more than one fleet update; give more digits");
            }
            first
        }
    };
    let Some((id, _)) = found else {
        bail!("there is no fleet update to steer");
    };
    let _control = hub.fleet_control();
    let row = hub
        .db
        .steer_fleet_update(&id, action, actor, crate::now_secs())?;
    eprintln!(
        "vk-hub: {actor} {} fleet update {}",
        action.done(),
        crate::rollout::short_id(&id)
    );
    hub.touch();
    Ok(FleetUpdate::new(id, row))
}

/// What the hub knows of itself, for a step.
fn hub_facts(hub: &Hub) -> HubFacts {
    let status = crate::update::status(hub);
    HubFacts {
        version: status.version,
        last: status.last.map(|l| (l.id, l.outcome)),
        under_way: hub.self_update.get().is_some_and(|u| u.under_way()),
    }
}

/// Step every fleet update this hub drives once, from a blocking thread; ask the hub to
/// update itself where one says to. The peers given a command, and whether anything changed.
pub fn advance(hub: &Arc<Hub>, not_before: u64) -> Result<(bool, Vec<String>)> {
    let mut changed = false;
    let mut issued = Vec::new();
    for (id, row) in hub.db.fleet_updates()? {
        if !crate::store::drives(&row) {
            continue;
        }
        let facts = hub_facts(hub);
        let advanced =
            hub.db
                .advance_fleet_update(&id, crate::now_secs(), not_before, &facts, &**hub)?;
        changed |= advanced.changed;
        issued.extend(advanced.issued);
        if let Some((attempt, sha256)) = advanced.start_hub {
            changed |= dispatch_hub(hub, &id, &attempt, &sha256)?;
        }
    }
    Ok((changed, issued))
}

/// Ask the hub to update itself to release `sha256` under `attempt`, fleet update `id`'s, if
/// `id` still runs and waits for it: an operator may have paused or aborted it since the
/// attempt was recorded. Whether `id` changed.
pub(super) fn dispatch_hub(hub: &Arc<Hub>, id: &str, attempt: &str, sha256: &str) -> Result<bool> {
    let _control = hub.fleet_control();
    if !hub.db.fleet_hub_due(id, attempt)? {
        return Ok(false);
    }
    let actor = crate::store::fleet_update_actor(id);
    if let Err(e) = crate::update::start_for_plan(hub, &actor, sha256, attempt) {
        eprintln!("vk-hub: {actor}: updating the hub: {e:#}");
        hub.db
            .fail_fleet_hub(id, attempt, &format!("{e:#}"), crate::now_secs())?;
        return Ok(true);
    }
    Ok(false)
}

/// One line of `vk-hub fleet-update list`.
pub fn line(s: &Summary) -> String {
    let at = match s.state {
        PlanState::Running | PlanState::Paused { .. } => format!(", {}", s.phase.name()),
        _ => String::new(),
    };
    format!(
        "{}  {}  {}{at}  started {} by {}",
        s.id,
        s.version,
        s.state.name(),
        crate::utc(s.created_at),
        s.created_by
    )
}

/// `vk-hub fleet-update`: a fleet update, phase by phase and member by member.
pub fn render(f: &FleetUpdate, now: u64) -> String {
    let r = &f.row;
    let mut out = format!("{}\n", line(&Summary::of(f)));
    match &r.state {
        PlanState::Paused { reason } | PlanState::Aborted { reason } => {
            out.push_str(&format!("  why: {reason}\n"));
        }
        _ => {}
    }
    for (phase, m) in r.members() {
        let status = match &m.status {
            MemberStatus::Pending => "pending".to_string(),
            MemberStatus::Updating { command, since } => format!(
                "updating for {} ({command})",
                crate::human_duration(std::time::Duration::from_secs(now.saturating_sub(*since)))
            ),
            MemberStatus::Verified { .. } => format!("verified at {} or newer", r.version),
            MemberStatus::Failed { reason, .. } => format!("failed: {reason}"),
        };
        out.push_str(&format!(
            "  {:<10}  {:<24}  {:<10}  {status}\n",
            phase_noun(phase),
            member_name(m),
            m.from.as_deref().unwrap_or("-"),
        ));
    }
    for phase in Phase::MEMBERS {
        let counts: Vec<String> = f
            .omitted
            .iter()
            .filter(|o| o.phase == phase)
            .map(|o| format!("{} {}", o.count, o.status))
            .collect();
        if !counts.is_empty() {
            let total: usize = f
                .omitted
                .iter()
                .filter(|o| o.phase == phase)
                .map(|o| o.count)
                .sum();
            out.push_str(&format!(
                "  {:<10}  and {total} more: {}\n",
                phase_noun(phase),
                counts.join(", ")
            ));
        }
    }
    if let Some(rollout) = &r.rollout {
        out.push_str(&format!(
            "  nodes are updated by rollout {}\n",
            crate::rollout::short_id(rollout)
        ));
    }
    out
}

/// `vk-hub fleet-update plan`: what an update to the newest version held would do.
pub fn render_preview(p: &Preview) -> String {
    let Some(version) = &p.version else {
        return "the hub holds no release\n".to_string();
    };
    let mut out = format!(
        "update everything to {version}: {} member(s) behind",
        p.behind()
    );
    match p.unknown() {
        0 => out.push('\n'),
        n => out.push_str(&format!(", {n} with no version reported\n")),
    }
    let r = &p.releases;
    for (program, sha) in [
        (Program::Hub, &r.hub),
        (Program::Gitlab, &r.gitlab),
        (Program::Registry, &r.registry),
        (Program::Vk, &r.vk),
    ] {
        if let Some(sha) = sha {
            out.push_str(&format!("  {program} {version}  {sha}\n"));
        }
    }
    for (phase, c) in p.members() {
        out.push_str(&format!(
            "  {:<10}  {:<24}  {:<10}  {}{}\n",
            phase_noun(phase),
            candidate_name(c),
            c.version.as_deref().unwrap_or("-"),
            if c.behind {
                "behind"
            } else if c.unknown() {
                "version unknown"
            } else {
                "up to date"
            },
            if c.connected { "" } else { ", offline" },
        ));
    }
    for why in &p.blockers {
        out.push_str(&format!("  blocked: {why}\n"));
    }
    out
}

fn phase_noun(phase: Phase) -> &'static str {
    match phase {
        Phase::Hub => "hub",
        Phase::Relays => "relay",
        Phase::Registries => "registry",
        Phase::Nodes | Phase::Done => "node",
    }
}

fn member_name(m: &Member) -> String {
    if vk_hub_proto::valid_id(&m.id) {
        format!("{} ({})", m.hostname, crate::rollout::short_id(&m.id))
    } else {
        m.hostname.clone()
    }
}

fn candidate_name(c: &Candidate) -> String {
    if vk_hub_proto::valid_id(&c.id) {
        format!("{} ({})", c.hostname, crate::rollout::short_id(&c.id))
    } else {
        c.hostname.clone()
    }
}
