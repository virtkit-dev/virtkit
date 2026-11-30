//! Fleet updates step by step, on a clock of their own: each test sets `now` itself.

use super::*;
use crate::rollout::{RolloutAction, RolloutNode};

mod store;

const X: &str = "0.200.0";
const OLD: &str = "0.199.0";
const HUB_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const GITLAB_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const REGISTRY_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const VK_SHA: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn member(id: &str) -> Member {
    Member {
        id: id.into(),
        hostname: format!("host-{id}"),
        from: Some(OLD.into()),
        status: MemberStatus::Pending,
        turn_at: None,
        unhealthy: Vec::new(),
        done_at: None,
        last_command: None,
    }
}

fn plan(relays: &[&str], registries: &[&str], nodes: &[&str]) -> PlanRow {
    PlanRow {
        format: FORMAT,
        version: X.into(),
        created_at: 0,
        created_by: "uid 0".into(),
        releases: Releases {
            hub: Some(HUB_SHA.into()),
            gitlab: Some(GITLAB_SHA.into()),
            registry: Some(REGISTRY_SHA.into()),
            vk: Some(VK_SHA.into()),
        },
        state: PlanState::Running,
        phase: Phase::Hub,
        phase_since: 0,
        hub: member("hub"),
        relays: relays.iter().map(|id| member(id)).collect(),
        registries: registries.iter().map(|id| member(id)).collect(),
        nodes: nodes.iter().map(|id| member(id)).collect(),
        rollout: None,
    }
}

fn peer(version: &str, heartbeat_at: u64) -> PeerFacts {
    PeerFacts {
        connected: true,
        version: Some(version.into()),
        heartbeat_at: Some(heartbeat_at),
        ..PeerFacts::default()
    }
}

fn node(version: &str, sha: &str) -> NodeFacts {
    NodeFacts {
        connected: true,
        vk: Some(version.into()),
        vk_sha256: Some(sha.into()),
        state: Some(NodeState::Ready),
        monitored_only: false,
        stale: false,
    }
}

/// What the store does with an effect: commands get IDs, the hub's update an ID.
fn apply(plan: &mut PlanRow, effects: &[Effect], now: u64) {
    for e in effects {
        match e {
            Effect::StartHub => {
                plan.hub.status = MemberStatus::Updating {
                    command: "attempt-1".into(),
                    since: now,
                };
            }
            Effect::Issue { phase, index } => {
                let m = &mut plan.phase_members_mut(*phase)[*index];
                m.last_command = Some(format!("c-{}", m.id));
                m.status = MemberStatus::Updating {
                    command: format!("c-{}", m.id),
                    since: now,
                };
            }
            Effect::StartRollout => plan.rollout = Some("abcdabcd".into()),
            _ => {}
        }
    }
}

fn issued(effects: &[Effect]) -> Vec<(Phase, usize)> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Issue { phase, index } => Some((*phase, *index)),
            _ => None,
        })
        .collect()
}

fn hub_on(version: &str, last: Option<(&str, Option<Outcome>)>) -> HubFacts {
    HubFacts {
        version: version.into(),
        last: last.map(|(id, o)| (id.into(), o)),
        under_way: false,
    }
}

/// A command's facts, once acked with `outcome` at `at`.
fn acked(outcome: Option<Outcome>, at: Option<u64>) -> Option<CommandFacts> {
    Some(CommandFacts {
        live: matches!(outcome, None | Some(Outcome::Accepted)),
        outcome,
        outcome_at: at,
    })
}

fn paused_for(p: &PlanRow) -> &str {
    match &p.state {
        PlanState::Paused { reason } => reason,
        other => panic!("not paused but {other:?}"),
    }
}

/// The hub's update is recorded before it is asked for; one never recorded by the hub — it
/// stopped in between — is asked for again under the same ID; the next phase starts only once
/// the release passed and runs.
#[test]
fn the_hub_updates_under_an_id_recorded_first_and_asked_again_after_a_crash() {
    let mut p = plan(&["r1"], &[], &[]);
    let mut facts = Facts {
        hub: hub_on(OLD, None),
        ..Facts::default()
    };
    facts.relays.insert("r1".into(), peer(OLD, 5));
    let e = step(&mut p, &facts, 10, 0);
    assert_eq!(e, [Effect::StartHub]);
    apply(&mut p, &e, 10);
    // The hub stopped before it recorded the update: asked again, under the same ID.
    let e = step(&mut p, &facts, 20, 0);
    assert_eq!(
        e,
        [Effect::RestartHub {
            attempt: "attempt-1".into()
        }]
    );
    // Recorded and on trial: nothing more, and no relay is touched.
    facts.hub = HubFacts {
        under_way: true,
        ..hub_on(OLD, Some(("attempt-1", Some(Outcome::Accepted))))
    };
    assert!(step(&mut p, &facts, 30, 0).is_empty());
    // The release runs, its trial not over yet: still nothing for the relays.
    facts.hub = HubFacts {
        under_way: true,
        ..hub_on(X, Some(("attempt-1", Some(Outcome::Accepted))))
    };
    assert!(step(&mut p, &facts, 40, 0).is_empty());
    assert_eq!(p.phase, Phase::Hub);
    // It passed: the relays' phase starts in the same step.
    facts.hub = hub_on(X, Some(("attempt-1", Some(Outcome::Done))));
    let e = step(&mut p, &facts, 50, 0);
    assert!(p.hub.status.verified());
    assert_eq!(p.phase, Phase::Relays);
    assert_eq!(issued(&e), [(Phase::Relays, 0)]);
}

/// A release rolled back pauses the fleet update, as the previous hub reads it; a resume asks
/// for the hub's update anew.
#[test]
fn a_rolled_back_hub_pauses_and_a_resume_tries_again() {
    let mut p = plan(&[], &[], &[]);
    let mut facts = Facts {
        hub: hub_on(OLD, None),
        ..Facts::default()
    };
    let e = step(&mut p, &facts, 10, 0);
    apply(&mut p, &e, 10);
    facts.hub = hub_on(
        OLD,
        Some((
            "attempt-1",
            Some(Outcome::Failed {
                message: "rolled back: it did not pass its trial".into(),
            }),
        )),
    );
    step(&mut p, &facts, 20, 0);
    assert!(paused_for(&p).contains("rolled back"), "{}", paused_for(&p));
    assert!(p.holds());
    // Paused: nothing is asked for.
    assert!(step(&mut p, &facts, 30, 0).is_empty());
    control(&mut p, Action::Resume, "uid 0", 40).unwrap();
    assert_eq!(step(&mut p, &facts, 40, 0), [Effect::StartHub]);
}

/// The hub on the version already: its phase passes at once.
#[test]
fn a_hub_on_the_version_passes_at_once() {
    let mut p = plan(&[], &["g1"], &[]);
    p.releases.hub = None;
    let mut facts = Facts {
        hub: hub_on(X, None),
        ..Facts::default()
    };
    facts.registries.insert("g1".into(), peer(OLD, 1));
    let e = step(&mut p, &facts, 10, 0);
    assert_eq!(issued(&e), [(Phase::Registries, 0)]);
}

/// Relays update one at a time. Registry updates wait until every relay reports the target
/// version or newer and each updated relay sends a heartbeat after command completion.
#[test]
fn no_command_reaches_the_next_phase_before_the_last_is_verified() {
    let mut p = plan(&["r1", "r2"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    let mut facts = Facts {
        hub: hub_on(X, None),
        ..Facts::default()
    };
    facts.relays.insert("r1".into(), peer(OLD, 1));
    facts.relays.insert("r2".into(), peer(OLD, 1));
    facts.registries.insert("g1".into(), peer(OLD, 1));
    let e = step(&mut p, &facts, 10, 0);
    assert_eq!(issued(&e), [(Phase::Relays, 0)]);
    apply(&mut p, &e, 10);
    // Done, but no heartbeat since: r2 waits.
    let r1 = facts.relays.get_mut("r1").unwrap();
    r1.command = acked(Some(Outcome::Done), Some(20));
    r1.version = Some(X.into());
    assert!(issued(&step(&mut p, &facts, 21, 0)).is_empty());
    // A heartbeat since: r2's turn, still nothing for the registry.
    facts.relays.get_mut("r1").unwrap().heartbeat_at = Some(25);
    let e = step(&mut p, &facts, 26, 0);
    assert_eq!(issued(&e), [(Phase::Relays, 1)]);
    apply(&mut p, &e, 26);
    // r2 is held unhealthy after its update: the registry still waits, then the plan pauses.
    let r2 = facts.relays.get_mut("r2").unwrap();
    r2.command = acked(Some(Outcome::Done), Some(30));
    r2.version = Some(X.into());
    r2.heartbeat_at = Some(31);
    r2.unhealthy = vec!["ci".into()];
    for now in [40, 300, 30 + HEALTH_WAIT.as_secs()] {
        assert!(issued(&step(&mut p, &facts, now, 0)).is_empty(), "at {now}");
        assert_eq!(p.state, PlanState::Running);
    }
    let e = step(&mut p, &facts, 31 + HEALTH_WAIT.as_secs(), 0);
    assert!(issued(&e).is_empty());
    assert!(
        paused_for(&p).contains("unhealthy runner(s): ci"),
        "{}",
        paused_for(&p)
    );
    assert_eq!(p.phase, Phase::Relays);
    // Healthy again, resumed: r2, taken up again, runs the version with a heartbeat since its
    // phase began, and the registry's turn comes.
    let r2 = facts.relays.get_mut("r2").unwrap();
    r2.unhealthy.clear();
    r2.command.as_mut().unwrap().live = false;
    control(&mut p, Action::Resume, "uid 0", 2000).unwrap();
    let e = step(&mut p, &facts, 2000, 0);
    assert_eq!(issued(&e), [(Phase::Registries, 0)]);
    assert_eq!(p.phase, Phase::Registries);
}

/// A runner unhealthy before the fleet update started is not held against its relay.
#[test]
fn a_runner_unhealthy_from_the_start_is_excused() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].unhealthy = vec!["broken".into()];
    p.relays[0].status = MemberStatus::Updating {
        command: "c".into(),
        since: 1,
    };
    let mut facts = Facts::default();
    let mut r1 = peer(X, 9);
    r1.command = acked(Some(Outcome::Done), Some(5));
    r1.unhealthy = vec!["broken".into()];
    facts.relays.insert("r1".into(), r1);
    step(&mut p, &facts, 10, 0);
    assert!(p.relays[0].status.verified());
    assert_eq!(p.state, PlanState::Done);
}

/// An offline member is waited for, holding the next phase back, then pauses the update.
#[test]
fn an_offline_member_is_waited_for_then_pauses() {
    let mut p = plan(&["r1"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    let mut facts = Facts::default();
    facts.relays.insert(
        "r1".into(),
        PeerFacts {
            connected: false,
            ..peer(OLD, 1)
        },
    );
    facts.registries.insert("g1".into(), peer(OLD, 1));
    // Its turn starts the wait.
    step(&mut p, &facts, 100, 0);
    assert!(issued(&step(&mut p, &facts, 100 + OFFLINE_WAIT.as_secs(), 0)).is_empty());
    assert_eq!(p.state, PlanState::Running);
    step(&mut p, &facts, 101 + OFFLINE_WAIT.as_secs(), 0);
    assert!(paused_for(&p).contains("offline"), "{}", paused_for(&p));
}

/// At the target version, an updated registry's reported digest must match the pinned release.
#[test]
fn a_registry_must_run_the_release_itself() {
    let mut p = plan(&[], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Registries;
    p.registries[0].status = MemberStatus::Updating {
        command: "c".into(),
        since: 1,
    };
    let mut g1 = peer(X, 9);
    g1.sha256 = Some("ef".repeat(32));
    g1.command = acked(Some(Outcome::Done), Some(5));
    let mut facts = Facts::default();
    facts.registries.insert("g1".into(), g1);
    step(&mut p, &facts, 10, 0);
    assert!(!p.registries[0].status.verified());
    facts.registries.get_mut("g1").unwrap().sha256 = Some(REGISTRY_SHA.into());
    step(&mut p, &facts, 11, 0);
    assert!(p.registries[0].status.verified());
}

/// An update not done in time pauses the fleet update, but its command is adopted again on
/// resume rather than issued anew; no timeout is judged before `not_before`.
#[test]
fn a_late_update_is_adopted_again_on_resume() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Updating {
        command: "c-r1".into(),
        since: 0,
    };
    let late = UPDATE_WAIT.as_secs() + 1;
    let mut r1 = peer(OLD, 1);
    r1.command = acked(Some(Outcome::Accepted), Some(1));
    // Heard from lately.
    r1.heard_at = Some(late);
    let mut facts = Facts::default();
    facts.relays.insert("r1".into(), r1);
    step(&mut p, &facts, late, late + 1);
    assert_eq!(p.state, PlanState::Running, "judged before not_before");
    step(&mut p, &facts, late, 0);
    assert!(matches!(
        &p.relays[0].status,
        MemberStatus::Failed { command: Some(c), .. } if c == "c-r1"
    ));
    control(&mut p, Action::Resume, "uid 0", late + 5).unwrap();
    let e = step(&mut p, &facts, late + 5, 0);
    assert!(issued(&e).is_empty());
    assert!(
        matches!(&p.relays[0].status, MemberStatus::Updating { command, .. } if command == "c-r1")
    );
}

/// A refusal, or a member removed, pauses; nothing is left out silently.
#[test]
fn a_refusal_or_a_removal_pauses() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    let mut facts = Facts::default();
    facts.relays.insert(
        "r1".into(),
        PeerFacts {
            refusal: Some("its [hub] allow lacks update".into()),
            ..peer(OLD, 1)
        },
    );
    step(&mut p, &facts, 5, 0);
    assert!(paused_for(&p).contains("allow"));
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    step(&mut p, &Facts::default(), 5, 0);
    assert!(paused_for(&p).contains("removed"));
}

fn rollout_node(id: &str, status: NodeStatus) -> RolloutNode {
    RolloutNode {
        id: id.into(),
        hostname: id.into(),
        profile: "p".into(),
        wave: 0,
        status,
        planned_vk: None,
    }
}

fn rollout(state: RolloutState, nodes: Vec<RolloutNode>) -> RolloutRow {
    let mut r = plan(&[], &[], &[])
        .rollout_row(Vec::new(), "fleet update", 0)
        .unwrap();
    r.state = state;
    r.nodes = nodes;
    r
}

/// Nodes behind go to a rollout of the fleet update's own; a node it skips counts only when
/// found on the version; its pause pauses the fleet update, whose pause, resume and abort
/// steer it.
#[test]
fn nodes_are_updated_by_a_rollout_whose_every_node_is_checked() {
    let mut p = plan(&[], &[], &["n1", "n2", "n3"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.nodes[2].from = Some(X.into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    facts.nodes.insert("n2".into(), node(OLD, "bb"));
    // Already on the version, another build: left alone.
    facts.nodes.insert("n3".into(), node(X, "cc"));
    let e = step(&mut p, &facts, 10, 0);
    assert!(e.contains(&Effect::StartRollout));
    assert!(p.nodes[2].status.verified());
    apply(&mut p, &e, 10);
    // n1 updated, n2 still to come.
    facts.nodes.insert("n1".into(), node(X, VK_SHA));
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![
            rollout_node("n1", NodeStatus::Succeeded { at: 20 }),
            rollout_node("n2", NodeStatus::Pending),
        ],
    ));
    assert!(step(&mut p, &facts, 20, 0).is_empty());
    assert!(p.nodes[0].status.verified());
    assert_eq!(
        control(&mut p, Action::Pause, "uid 0", 21).unwrap()[0],
        Effect::SteerRollout(RolloutAction::Pause)
    );
    assert_eq!(
        control(&mut p, Action::Resume, "uid 0", 22).unwrap()[0],
        Effect::SteerRollout(RolloutAction::Resume)
    );
    // n2 skipped as monitored only: the fleet update pauses once the rollout ends.
    facts.rollout = Some(rollout(
        RolloutState::Done,
        vec![
            rollout_node("n1", NodeStatus::Succeeded { at: 20 }),
            rollout_node(
                "n2",
                NodeStatus::Skipped {
                    reason: "monitored only".into(),
                },
            ),
        ],
    ));
    step(&mut p, &facts, 30, 0);
    assert!(paused_for(&p).contains("monitored only"));
    assert_eq!(p.rollout, None, "a resume starts another rollout");
    // n2 updated by hand meanwhile: resumed, it is found on the version, and all is done.
    facts.nodes.insert("n2".into(), node(X, VK_SHA));
    facts.rollout = None;
    control(&mut p, Action::Resume, "uid 0", 40).unwrap();
    let e = step(&mut p, &facts, 40, 0);
    assert!(!e.contains(&Effect::StartRollout));
    assert_eq!(p.state, PlanState::Done);
    assert!(!p.holds());
}

/// A paused rollout pauses the fleet update.
#[test]
fn a_paused_rollout_pauses_the_fleet_update() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    facts.rollout = Some(rollout(
        RolloutState::Paused {
            reason: "a node failed: n1: validation failed".into(),
        },
        vec![rollout_node(
            "n1",
            NodeStatus::Failed {
                reason: "validation failed".into(),
                at: 5,
                ran: true,
            },
        )],
    ));
    step(&mut p, &facts, 10, 0);
    assert!(paused_for(&p).contains("validation failed"));
    assert!(
        p.rollout.is_some(),
        "a paused rollout is resumed, not replaced"
    );
}

/// A node the rollout updated must run the release itself, not another build of the version.
#[test]
fn a_node_updated_must_run_the_release_itself() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(X, "ee"));
    facts.rollout = Some(rollout(
        RolloutState::Done,
        vec![rollout_node("n1", NodeStatus::Succeeded { at: 5 })],
    ));
    step(&mut p, &facts, 10, 0);
    assert!(matches!(p.state, PlanState::Paused { .. }));
}

/// An abort stops dispatch at once, holds every other update back until the updates it
/// issued have ended, and leaves what was updated in place.
#[test]
fn an_abort_lets_updates_under_way_end_then_releases_the_hold() {
    let mut p = plan(&["r1", "r2"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Updating {
        command: "c-r1".into(),
        since: 0,
    };
    let mut facts = Facts::default();
    let mut r1 = peer(OLD, 1);
    r1.command = acked(Some(Outcome::Accepted), Some(1));
    facts.relays.insert("r1".into(), r1);
    facts.relays.insert("r2".into(), peer(OLD, 1));
    facts.registries.insert("g1".into(), peer(OLD, 1));
    control(&mut p, Action::Abort, "uid 0", 5).unwrap();
    assert!(p.holds());
    assert!(control(&mut p, Action::Resume, "uid 0", 6).is_err());
    let r1 = facts.relays.get_mut("r1").unwrap();
    r1.command = acked(Some(Outcome::Done), Some(10));
    r1.version = Some(X.into());
    r1.heartbeat_at = Some(11);
    let e = step(&mut p, &facts, 12, 0);
    assert!(issued(&e).is_empty());
    assert!(p.relays[0].status.verified());
    assert!(!p.holds());
    assert!(matches!(p.state, PlanState::Aborted { .. }));
}

/// An abort before the hub recorded its update: it never will, and the hold ends.
#[test]
fn an_abort_before_the_hub_recorded_its_update_ends_the_hold() {
    let mut p = plan(&[], &[], &[]);
    p.hub.status = MemberStatus::Updating {
        command: "attempt-1".into(),
        since: 0,
    };
    control(&mut p, Action::Abort, "uid 0", 1).unwrap();
    assert!(p.holds());
    let e = step(&mut p, &Facts::default(), 2, 0);
    assert!(!e.contains(&Effect::RestartHub {
        attempt: "attempt-1".into()
    }));
    assert!(!p.holds());
}

/// A plan written by a newer hub is held, never driven; what an older hub wrote, without the
/// fields added since, reads with their defaults, and unknown fields are ignored.
#[test]
fn plans_of_other_formats_are_read_safely() {
    let mut p = plan(&["r1"], &[], &[]);
    p.format = FORMAT + 1;
    assert!(step(&mut p, &Facts::default(), 5, 0).is_empty());
    let old = serde_json::json!({
        "version": X, "created_at": 1, "created_by": "uid 0", "releases": {},
        "state": {"state": "running"}, "phase": "relays", "phase_since": 1,
        "hub": {"id": "hub", "hostname": "this hub", "status": {"status": "verified", "at": 1}},
        "some_later_field": [1, 2, 3]
    });
    let row: PlanRow = serde_json::from_value(old).unwrap();
    assert_eq!(row.format, 0);
    assert!(row.relays.is_empty() && row.rollout.is_none());
    let back: PlanRow = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
    assert_eq!(back, p);
}

/// Versions are reached by numeric order: 0.100.0 is past 0.99.0.
#[test]
fn versions_are_reached_in_numeric_order() {
    assert!(reached(Some("0.100.0"), "0.99.0"));
    assert!(!reached(Some("0.99.0"), "0.100.0"));
    assert!(reached(Some("0.100.0"), "0.100.0"));
    assert!(!reached(None, "0.100.0"));
    assert!(!reached(Some("dev"), "0.100.0"));
}

/// The contracts a fleet update relies on: the protocol versions that take updates, and a
/// rollout telling a node it skipped from one it updated.
#[test]
fn the_contracts_it_relies_on_hold() {
    assert_eq!(vk_hub_proto::gitlab::UPDATES, 3);
    const { assert!(vk_hub_proto::gitlab::RELAY_PROTOCOL.min >= vk_hub_proto::gitlab::UPDATES) };
    assert_eq!(vk_hub_proto::STEERING, 2);
    let skipped = NodeStatus::Skipped {
        reason: "already runs the release".into(),
    };
    assert_ne!(skipped.name(), NodeStatus::Succeeded { at: 0 }.name());
}

/// A node failure pauses the fleet update; resumed, the rollout carries on without it, and once
/// it ends the node is retried by a rollout of its own instead of pausing the update again.
#[test]
fn a_resumed_node_failure_is_retried_by_another_rollout() {
    let mut p = plan(&[], &[], &["n1", "n2"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    facts.nodes.insert("n2".into(), node(OLD, "bb"));
    let failed = rollout_node(
        "n1",
        NodeStatus::Failed {
            reason: "validation failed".into(),
            at: 5,
            ran: true,
        },
    );
    facts.rollout = Some(rollout(
        RolloutState::Paused {
            reason: "a node failed".into(),
        },
        vec![failed.clone(), rollout_node("n2", NodeStatus::Pending)],
    ));
    step(&mut p, &facts, 10, 0);
    assert!(paused_for(&p).contains("validation failed"));
    control(&mut p, Action::Resume, "uid 0", 20).unwrap();
    // The rollout resumed, n1's failure stays its own.
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![failed.clone(), rollout_node("n2", NodeStatus::Pending)],
    ));
    for now in [20, 30] {
        step(&mut p, &facts, now, 0);
        assert_eq!(p.state, PlanState::Running, "at {now}");
    }
    assert_eq!(p.nodes[0].status, MemberStatus::Pending);
    // Done with n2: n1 goes to a rollout of its own.
    facts.nodes.insert("n2".into(), node(X, VK_SHA));
    facts.rollout = Some(rollout(
        RolloutState::Done,
        vec![failed, rollout_node("n2", NodeStatus::Succeeded { at: 40 })],
    ));
    let e = step(&mut p, &facts, 40, 0);
    assert_eq!(p.state, PlanState::Running);
    assert!(p.nodes[1].status.verified());
    assert!(e.contains(&Effect::StartRollout), "{e:?}");
}

/// A node the rollout is updating holds every other update back after an abort, until its
/// update ends; so does a relay command that timed out but may still run.
#[test]
fn an_abort_holds_while_any_update_it_issued_may_still_run() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    let updating = NodeStatus::Updating {
        command: "c-n1".into(),
        since: 5,
        resume: NodeState::Ready,
        drained_at: None,
    };
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", updating.clone())],
    ));
    step(&mut p, &facts, 10, 0);
    assert!(
        matches!(&p.nodes[0].status, MemberStatus::Updating { command, .. } if command == "c-n1")
    );
    control(&mut p, Action::Abort, "uid 0", 11).unwrap();
    facts.rollout = Some(rollout(
        RolloutState::Aborted {
            reason: "aborted".into(),
        },
        vec![rollout_node("n1", updating)],
    ));
    step(&mut p, &facts, 12, 0);
    assert!(p.holds());
    facts.rollout = Some(rollout(
        RolloutState::Aborted {
            reason: "aborted".into(),
        },
        vec![rollout_node("n1", NodeStatus::Succeeded { at: 13 })],
    ));
    step(&mut p, &facts, 14, 0);
    assert!(!p.holds());

    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Updating {
        command: "c-r1".into(),
        since: 0,
    };
    let late = UPDATE_WAIT.as_secs() + 1;
    let mut r1 = peer(OLD, 1);
    r1.command = acked(Some(Outcome::Accepted), Some(1));
    // Heard from lately.
    r1.heard_at = Some(late);
    let mut facts = Facts::default();
    facts.relays.insert("r1".into(), r1);
    step(&mut p, &facts, late, 0);
    assert!(matches!(p.state, PlanState::Paused { .. }));
    control(&mut p, Action::Abort, "uid 0", late + 1).unwrap();
    step(&mut p, &facts, late + 2, 0);
    assert!(p.holds(), "its command may still run");
    facts.relays.get_mut("r1").unwrap().command = acked(
        Some(Outcome::Failed {
            message: "no".into(),
        }),
        Some(late + 3),
    );
    step(&mut p, &facts, late + 4, 0);
    assert!(!p.holds());
}

/// A node that failed waiting to report, then dispatched by its resumed rollout before the
/// next step retried it, holds every other update back after an abort until its update ends.
#[test]
fn an_abort_right_after_a_resume_holds_for_a_node_the_rollout_dispatched() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            stale: true,
            ..node(OLD, "aa")
        },
    );
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", NodeStatus::Pending)],
    ));
    step(&mut p, &facts, 10, 0);
    step(&mut p, &facts, 11 + HEALTH_WAIT.as_secs(), 0);
    assert!(is_failed(&p.nodes[0]), "{:?}", p.nodes[0].status);
    let resumed = 20 + HEALTH_WAIT.as_secs();
    control(&mut p, Action::Resume, "uid 0", resumed).unwrap();
    // The rollout resumed with the plan and dispatched n1 before the plan's next step.
    let updating = NodeStatus::Updating {
        command: "c-n1".into(),
        since: resumed + 1,
        resume: NodeState::Ready,
        drained_at: None,
    };
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", updating.clone())],
    ));
    // As an abort does in the store: the rollout's commands first.
    track_rollout(&mut p, facts.rollout.as_ref());
    control(&mut p, Action::Abort, "uid 0", resumed + 2).unwrap();
    assert!(p.holds(), "{:?}", p.nodes[0].status);
    facts.rollout = Some(rollout(
        RolloutState::Aborted {
            reason: "aborted".into(),
        },
        vec![rollout_node("n1", updating)],
    ));
    step(&mut p, &facts, resumed + 3, 0);
    assert!(p.holds());
    facts.rollout = Some(rollout(
        RolloutState::Aborted {
            reason: "aborted".into(),
        },
        vec![rollout_node(
            "n1",
            NodeStatus::Succeeded { at: resumed + 4 },
        )],
    ));
    step(&mut p, &facts, resumed + 5, 0);
    assert!(!p.holds());
}

/// Before the next phase, a verified relay removed, or newly unhealthy, is waited for again:
/// the plan neither waits forever nor moves on.
#[test]
fn the_phase_barrier_checks_every_member_again() {
    let verified = |p: &mut PlanRow| {
        p.hub.status = MemberStatus::Verified { at: 0 };
        p.phase = Phase::Relays;
        p.relays[0].status = MemberStatus::Verified { at: 1 };
    };
    let mut p = plan(&["r1"], &["g1"], &[]);
    verified(&mut p);
    let mut facts = Facts::default();
    facts.registries.insert("g1".into(), peer(OLD, 1));
    for now in [10, 11] {
        assert!(issued(&step(&mut p, &facts, now, 0)).is_empty());
    }
    assert!(paused_for(&p).contains("removed"), "{:?}", p.state);

    let mut p = plan(&["r1"], &["g1"], &[]);
    verified(&mut p);
    let mut r1 = peer(X, 5);
    r1.unhealthy = vec!["ci".into()];
    facts.relays.insert("r1".into(), r1);
    assert!(issued(&step(&mut p, &facts, 10, 0)).is_empty());
    assert_eq!(p.phase, Phase::Relays);
    assert!(!p.relays[0].status.verified());
    // Waited for again from its next turn.
    step(&mut p, &facts, 20, 0);
    step(&mut p, &facts, 20 + HEALTH_WAIT.as_secs(), 0);
    assert_eq!(p.state, PlanState::Running);
    step(&mut p, &facts, 21 + HEALTH_WAIT.as_secs(), 0);
    assert!(paused_for(&p).contains("unhealthy runner(s): ci"));
}

/// A registry that came back with another build pauses the plan; resumed, it is still held to
/// the release, not taken as already updated.
#[test]
fn a_resume_holds_a_registry_to_the_release() {
    let mut p = plan(&[], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Registries;
    p.registries[0].status = MemberStatus::Updating {
        command: "c".into(),
        since: 1,
    };
    let mut g1 = peer(X, 9);
    g1.sha256 = Some("ef".repeat(32));
    g1.command = Some(CommandFacts {
        outcome: Some(Outcome::Done),
        outcome_at: Some(5),
        live: false,
    });
    let mut facts = Facts::default();
    facts.registries.insert("g1".into(), g1);
    let late = 10 + HEALTH_WAIT.as_secs();
    step(&mut p, &facts, late, 0);
    assert!(paused_for(&p).contains("another build"), "{:?}", p.state);
    control(&mut p, Action::Resume, "uid 0", late + 1).unwrap();
    step(&mut p, &facts, late + 1, 0);
    assert!(!p.registries[0].status.verified());
    assert_eq!(p.state, PlanState::Running);
}

/// A node already on the version counts once back: one monitored only, which reports no
/// state, at once; one offline is waited for, then pauses the plan.
#[test]
fn a_node_already_on_the_version_is_waited_for_then_pauses() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.nodes[0].from = Some(X.into());
    let mut facts = Facts::default();
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            state: None,
            monitored_only: true,
            ..node(X, "cc")
        },
    );
    step(&mut p, &facts, 10, 0);
    assert_eq!(p.state, PlanState::Done);

    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.nodes[0].from = Some(X.into());
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            connected: false,
            ..node(X, "cc")
        },
    );
    let e = step(&mut p, &facts, 10, 0);
    assert!(!e.contains(&Effect::StartRollout));
    // Not judged late before the hub's peers had their chance to reconnect.
    let late = 11 + OFFLINE_WAIT.as_secs();
    step(&mut p, &facts, late, late + 1);
    assert_eq!(p.state, PlanState::Running);
    step(&mut p, &facts, late, 0);
    assert!(paused_for(&p).contains("offline"), "{:?}", p.state);
}

/// An offline relay is not judged late before `not_before`, as it may not have reconnected to
/// a hub that has just started.
#[test]
fn an_offline_peer_is_not_judged_late_before_not_before() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    let mut facts = Facts::default();
    facts.relays.insert(
        "r1".into(),
        PeerFacts {
            connected: false,
            ..peer(OLD, 1)
        },
    );
    step(&mut p, &facts, 100, 0);
    let late = 101 + OFFLINE_WAIT.as_secs();
    step(&mut p, &facts, late, late + 60);
    assert_eq!(p.state, PlanState::Running);
}

/// A hub current when the plan started, found behind before its turn, is not taken as
/// updated: the plan holds no release for it, and pauses.
#[test]
fn a_hub_found_behind_with_no_release_pauses() {
    let mut p = plan(&["r1"], &[], &[]);
    p.releases.hub = None;
    p.hub.from = Some(X.into());
    let e = step(&mut p, &Facts::default(), 10, 0);
    assert!(!p.hub.status.verified());
    assert!(!e.contains(&Effect::StartHub));
    assert!(paused_for(&p).contains("holds no release"), "{:?}", p.state);
}

/// A node current when the plan started, found behind in its turn, pauses the plan: there is
/// no release to roll out to it.
#[test]
fn a_node_found_behind_with_no_release_pauses() {
    let mut p = plan(&[], &[], &["n1"]);
    p.releases.vk = None;
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.nodes[0].from = Some(X.into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    let e = step(&mut p, &facts, 10, 0);
    assert!(!e.contains(&Effect::StartRollout), "{e:?}");
    assert!(paused_for(&p).contains("holds no release"), "{:?}", p.state);
}

/// A relay paused for no heartbeat after its update was done passes on resume only on a
/// heartbeat after that, not on one sent before it while its phase ran.
#[test]
fn a_resume_waits_for_a_heartbeat_after_the_update_was_done() {
    let mut p = plan(&["r1"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.phase_since = 5;
    p.relays[0].status = MemberStatus::Updating {
        command: "c-r1".into(),
        since: 10,
    };
    let mut r1 = peer(X, 15);
    r1.command = acked(Some(Outcome::Done), Some(20));
    let mut facts = Facts::default();
    facts.relays.insert("r1".into(), r1);
    facts.registries.insert("g1".into(), peer(OLD, 1));
    step(&mut p, &facts, 21 + HEALTH_WAIT.as_secs(), 0);
    assert!(
        paused_for(&p).contains("no heartbeat since"),
        "{}",
        paused_for(&p)
    );
    let resumed = 30 + HEALTH_WAIT.as_secs();
    control(&mut p, Action::Resume, "uid 0", resumed).unwrap();
    let e = step(&mut p, &facts, resumed, 0);
    assert!(issued(&e).is_empty(), "{e:?}");
    assert!(!p.relays[0].status.verified());
    facts.relays.get_mut("r1").unwrap().heartbeat_at = Some(resumed + 1);
    let e = step(&mut p, &facts, resumed + 2, 0);
    assert_eq!(issued(&e), [(Phase::Registries, 0)]);
}

/// A relay whose update timed out and then finished passes on resume only on a heartbeat after
/// it finished: the time it finished is kept for a failed member too.
#[test]
fn a_late_finish_of_a_failed_update_still_sets_its_cutoff() {
    let mut p = plan(&["r1"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Failed {
        reason: "not updated within 30m".into(),
        at: 40,
        command: Some("c-r1".into()),
    };
    p.state = PlanState::Paused {
        reason: "not updated".into(),
    };
    let mut r1 = peer(X, 50);
    r1.command = acked(Some(Outcome::Done), Some(60));
    let mut facts = Facts::default();
    facts.relays.insert("r1".into(), r1);
    facts.registries.insert("g1".into(), peer(OLD, 1));
    step(&mut p, &facts, 61, 0);
    control(&mut p, Action::Resume, "uid 0", 62).unwrap();
    let e = step(&mut p, &facts, 63, 0);
    assert!(issued(&e).is_empty(), "{e:?}");
    assert!(!p.relays[0].status.verified(), "{:?}", p.relays[0].status);
    facts.relays.get_mut("r1").unwrap().heartbeat_at = Some(64);
    let e = step(&mut p, &facts, 65, 0);
    assert_eq!(issued(&e), [(Phase::Registries, 0)]);
}

/// A relay verified on resume whose update then reports done must send a heartbeat after that
/// before the registries start, even once the next relay is done.
#[test]
fn a_finish_after_resume_still_needs_a_heartbeat_after_it() {
    let mut p = plan(&["r1", "r2"], &["g1"], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Failed {
        reason: "refused".into(),
        at: 40,
        command: Some("c-r1".into()),
    };
    p.state = PlanState::Paused {
        reason: "refused".into(),
    };
    let mut r1 = peer(X, 50);
    r1.command = Some(CommandFacts {
        outcome: None,
        outcome_at: None,
        live: false,
    });
    let mut facts = Facts::default();
    facts.relays.insert("r1".into(), r1);
    facts.relays.insert("r2".into(), peer(OLD, 1));
    facts.registries.insert("g1".into(), peer(OLD, 1));
    control(&mut p, Action::Resume, "uid 0", 60).unwrap();
    let e = step(&mut p, &facts, 61, 0);
    assert!(p.relays[0].status.verified(), "{:?}", p.relays[0].status);
    assert_eq!(issued(&e), [(Phase::Relays, 1)]);
    apply(&mut p, &e, 61);
    facts.relays.get_mut("r1").unwrap().command = acked(Some(Outcome::Done), Some(70));
    let mut r2 = peer(X, 80);
    r2.command = acked(Some(Outcome::Done), Some(75));
    facts.relays.insert("r2".into(), r2);
    let e = step(&mut p, &facts, 81, 0);
    assert!(issued(&e).is_empty(), "{e:?}");
    assert_eq!(p.phase, Phase::Relays);
    facts.relays.get_mut("r1").unwrap().heartbeat_at = Some(82);
    let e = step(&mut p, &facts, 83, 0);
    assert_eq!(issued(&e), [(Phase::Registries, 0)]);
}

/// An abort expires the relay and registry commands the plan still waits for; one called off
/// before its peer took it fails at once, and holds nothing back.
#[test]
fn an_abort_calls_off_the_commands_not_taken() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    p.relays[0].status = MemberStatus::Updating {
        command: "c-r1".into(),
        since: 0,
    };
    let e = control(&mut p, Action::Abort, "uid 0", 5).unwrap();
    assert!(e.contains(&Effect::Cancel {
        phase: Phase::Relays,
        member: "r1".into(),
        command: "c-r1".into(),
    }));
    assert!(p.holds());
    let mut facts = Facts::default();
    let mut r1 = peer(OLD, 1);
    r1.command = Some(CommandFacts::default());
    facts.relays.insert("r1".into(), r1);
    step(&mut p, &facts, 6, 0);
    assert!(!p.holds(), "{:?}", p.relays[0].status);
}

/// A relay that reconnected is judged only once its new session reported: what the last one
/// reported may predate a rollback.
#[test]
fn a_relay_not_yet_reported_in_its_session_is_waited_for() {
    let mut p = plan(&["r1"], &[], &[]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Relays;
    let mut facts = Facts::default();
    let mut r1 = peer(X, 5);
    r1.stale = true;
    facts.relays.insert("r1".into(), r1);
    let e = step(&mut p, &facts, 10, 0);
    assert!(issued(&e).is_empty(), "{e:?}");
    assert!(!p.relays[0].status.verified());
    let e = step(&mut p, &facts, 11 + HEALTH_WAIT.as_secs(), 0);
    assert!(issued(&e).is_empty(), "{e:?}");
    assert!(
        paused_for(&p).contains("not reported"),
        "{}",
        paused_for(&p)
    );
}

/// A node's end the rollout recorded just before an abort stays with the plan: the plan, still
/// running when it saw it, does not take the node back to pending, and once aborted records it.
#[test]
fn an_abort_keeps_a_node_s_end_recorded_just_before() {
    for (end, verified) in [
        (NodeStatus::Succeeded { at: 11 }, true),
        (
            NodeStatus::Failed {
                reason: "validation failed".into(),
                at: 11,
                ran: true,
            },
            false,
        ),
    ] {
        let mut p = plan(&[], &[], &["n1", "n2"]);
        p.hub.status = MemberStatus::Verified { at: 0 };
        p.phase = Phase::Nodes;
        p.rollout = Some("abcdabcd".into());
        p.nodes[0].status = MemberStatus::Updating {
            command: "c1".into(),
            since: 10,
        };
        let mut facts = Facts::default();
        // Not back in session yet: the plan waits to see it.
        facts.nodes.insert(
            "n1".into(),
            NodeFacts {
                stale: true,
                ..node(X, VK_SHA)
            },
        );
        facts.nodes.insert("n2".into(), node(OLD, "aa"));
        let mut n2 = rollout_node("n2", NodeStatus::Pending);
        n2.wave = 1;
        facts.rollout = Some(rollout(
            RolloutState::Running,
            vec![rollout_node("n1", end.clone()), n2],
        ));
        // A failure pauses the plan at once; a success waits for the node.
        step(&mut p, &facts, 12, 0);
        assert_ne!(p.nodes[0].status, MemberStatus::Pending, "{end:?}");
        let _ = control(&mut p, Action::Abort, "uid 0", 13);
        if let Some(r) = facts.rollout.as_mut() {
            r.state = RolloutState::Aborted {
                reason: "aborted by uid 0".into(),
            };
        }
        step(&mut p, &facts, 14, 0);
        assert_eq!(p.nodes[0].status.verified(), verified, "{end:?}");
        assert_eq!(is_failed(&p.nodes[0]), !verified, "{end:?}");
        assert!(!p.holds(), "{:?}", p.nodes[0].status);
    }
}

/// A node in session that never says what it runs holds its rollout wave only for as long as a
/// node may take to report: then the plan pauses.
#[test]
fn a_node_that_never_reports_pauses_its_rollout() {
    let mut p = plan(&[], &[], &["n1"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            stale: true,
            ..node(OLD, "aa")
        },
    );
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", NodeStatus::Pending)],
    ));
    step(&mut p, &facts, 10, 0);
    assert_eq!(p.state, PlanState::Running);
    let e = step(&mut p, &facts, 11 + HEALTH_WAIT.as_secs(), 0);
    assert!(
        paused_for(&p).contains("not reported"),
        "{}",
        paused_for(&p)
    );
    assert!(
        e.contains(&Effect::SteerRollout(RolloutAction::Pause)),
        "{e:?}"
    );
}

/// A node the rollout left out, already on the version, is held to its deadlines while the
/// rollout runs: offline for too long, it pauses the plan then, not once the rollout is over.
#[test]
fn a_node_outside_the_rollout_is_judged_while_it_runs() {
    let mut p = plan(&[], &[], &["n1", "n2"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    p.nodes[1].from = Some(X.into());
    let mut facts = Facts::default();
    facts.nodes.insert("n1".into(), node(OLD, "aa"));
    facts.nodes.insert(
        "n2".into(),
        NodeFacts {
            connected: false,
            ..node(X, "cc")
        },
    );
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node(
            "n1",
            NodeStatus::Updating {
                command: "c1".into(),
                since: 10,
                resume: NodeState::Ready,
                drained_at: None,
            },
        )],
    ));
    let e = step(&mut p, &facts, 10, 0);
    assert!(!e.contains(&Effect::StartRollout), "{e:?}");
    assert_eq!(p.state, PlanState::Running);
    let e = step(&mut p, &facts, 11 + OFFLINE_WAIT.as_secs(), 0);
    assert!(!e.contains(&Effect::StartRollout), "{e:?}");
    assert!(paused_for(&p).contains("offline"), "{:?}", p.state);
}

/// A node the rollout updated, gone offline before the next wave, holds it only for as long as
/// an offline member is waited for: then the plan pauses.
#[test]
fn an_updated_node_gone_offline_pauses_its_rollout_in_time() {
    let mut p = plan(&[], &[], &["n1", "n2"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            connected: false,
            stale: true,
            ..node(X, VK_SHA)
        },
    );
    facts.nodes.insert("n2".into(), node(OLD, "aa"));
    let mut n2 = rollout_node("n2", NodeStatus::Pending);
    n2.wave = 1;
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", NodeStatus::Succeeded { at: 5 }), n2],
    ));
    step(&mut p, &facts, 10, 0);
    step(&mut p, &facts, 10 + OFFLINE_WAIT.as_secs(), 0);
    assert_eq!(p.state, PlanState::Running);
    step(&mut p, &facts, 11 + OFFLINE_WAIT.as_secs(), 0);
    assert!(paused_for(&p).contains("offline"), "{:?}", p.state);
}

/// A canary updated, then draining or in maintenance while fresh reports keep coming, holds
/// the next wave only for as long as a member may take to be back: then the plan pauses.
#[test]
fn an_updated_node_kept_busy_pauses_its_rollout_in_time() {
    let mut p = plan(&[], &[], &["n1", "n2"]);
    p.hub.status = MemberStatus::Verified { at: 0 };
    p.phase = Phase::Nodes;
    p.rollout = Some("abcdabcd".into());
    let mut facts = Facts::default();
    facts.nodes.insert(
        "n1".into(),
        NodeFacts {
            state: Some(NodeState::Draining),
            ..node(X, VK_SHA)
        },
    );
    facts.nodes.insert("n2".into(), node(OLD, "aa"));
    let mut n2 = rollout_node("n2", NodeStatus::Pending);
    n2.wave = 1;
    facts.rollout = Some(rollout(
        RolloutState::Running,
        vec![rollout_node("n1", NodeStatus::Succeeded { at: 5 }), n2],
    ));
    step(&mut p, &facts, 10, 0);
    // Another busy state does not start the wait afresh.
    facts.nodes.get_mut("n1").unwrap().state = Some(NodeState::Maintenance);
    step(&mut p, &facts, 10 + HEALTH_WAIT.as_secs(), 0);
    assert_eq!(p.state, PlanState::Running);
    let e = step(&mut p, &facts, 11 + HEALTH_WAIT.as_secs(), 0);
    assert!(paused_for(&p).contains("not ready"), "{:?}", p.state);
    assert!(
        e.contains(&Effect::SteerRollout(RolloutAction::Pause)),
        "{e:?}"
    );
}

/// An update issued over an unknown version, as an older hub left it, waits for the session to
/// say what its peer runs, and reaches it only if that is behind the update.
#[test]
fn an_update_issued_over_an_unknown_version_goes_only_to_a_peer_behind() {
    use crate::store::{Delivery, update_delivery};
    assert_eq!(update_delivery(X, None, None, "vk"), Delivery::Hold);
    assert_eq!(update_delivery(X, None, Some(OLD), "vk"), Delivery::Send);
    for running in [X, "0.201.0"] {
        assert!(
            matches!(
                update_delivery(X, None, Some(running), "vk"),
                Delivery::Withhold(_)
            ),
            "{running}"
        );
    }
    assert_eq!(update_delivery(X, Some(X), Some(X), "vk"), Delivery::Send);
}
