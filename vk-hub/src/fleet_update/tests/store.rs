//! Fleet updates in the database: each step written whole with the commands it issues, and the
//! hold they keep on every other update.

use std::time::Duration;

use vk_hub_proto::gitlab;

use super::*;
use crate::store::{Db, RelayEnrollment, RelayWrite, ReleaseRow, TokenKind};
use crate::target::TargetRow;

const KEY: &str = "abababababababababababababababababababababababababababababababab";

/// Peers each live in the session numbered; any other offline.
struct Live(Vec<(String, u64)>);

impl crate::store::Sessions for Live {
    fn connected(&self, id: &str) -> bool {
        self.0.iter().any(|(p, _)| p == id)
    }

    fn current(&self, id: &str, recorded: Option<u64>) -> bool {
        self.0.iter().any(|(p, s)| p == id && recorded == Some(*s))
    }
}

fn live(peers: &[(&str, u64)]) -> Live {
    Live(peers.iter().map(|(p, s)| (p.to_string(), *s)).collect())
}

/// A database holding the releases [`plan`] names, and relay `r1` on [`OLD`], taking updates.
fn db_with_relay() -> (Db, String) {
    let db = Db::open_memory().unwrap();
    for (sha, program) in [
        (HUB_SHA, "vk-hub"),
        (GITLAB_SHA, "vk-gitlab"),
        (REGISTRY_SHA, "vk-registry"),
        (VK_SHA, "vk"),
    ] {
        let row = ReleaseRow {
            version: X.into(),
            size: 1,
            signature: None,
            program: Some(program.into()),
            added_at: 0,
            added_by: "uid 0".into(),
        };
        db.add_release(sha, &row, "uid 0").unwrap();
    }
    let (token, _) = db
        .create_token_for(TokenKind::Gitlab, Duration::from_secs(60), None, "uid 0", 0)
        .unwrap();
    let RelayEnrollment::Enrolled { id } =
        db.enroll_relay(&token, KEY, "relay-1", "uid 0", 0).unwrap()
    else {
        panic!("not enrolled");
    };
    db.record_relay(
        &id,
        RelayWrite::Inventory(gitlab::Inventory {
            version: OLD.into(),
            hostname: "relay-1".into(),
            system_id: "s_0123456789ab".into(),
            allow: vec![gitlab::ALLOW_UPDATE.into()],
            ..gitlab::Inventory::default()
        }),
        0,
    )
    .unwrap();
    (db, id)
}

fn relay_updates(db: &Db, id: &str) -> usize {
    db.relay_commands(id)
        .unwrap()
        .iter()
        .filter(|c| matches!(c.command.op, gitlab::Operation::Update { .. }))
        .count()
}

/// A step's command is written with the state that records it: stepping again — as a hub
/// restarted would — adopts it rather than issue a second one.
#[test]
fn a_step_writes_its_command_with_its_state_once() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    let connected = |_: &str| true;
    let advanced = db
        .advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    assert!(advanced.changed);
    assert_eq!(advanced.issued, std::slice::from_ref(&relay));
    assert_eq!(relay_updates(&db, &relay), 1);
    let (_, stored) = db.fleet_update_holding().unwrap().unwrap();
    let MemberStatus::Updating { command, .. } = &stored.relays[0].status else {
        panic!("{:?}", stored.relays[0].status);
    };
    assert_eq!(&db.relay_commands(&relay).unwrap()[0].command.id, command);
    for now in [11, 12] {
        let again = db
            .advance_fleet_update("f1", now, 0, &hub, &connected)
            .unwrap();
        assert!(again.issued.is_empty());
    }
    assert_eq!(relay_updates(&db, &relay), 1);
}

/// While a fleet update holds, no other update, rollout or target change is taken, nor is a
/// release it installs removed; once aborted with nothing under way, they are again.
#[test]
fn a_fleet_update_holds_every_other_update_back() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let update = gitlab::Operation::Update {
        version: X.into(),
        sha256: GITLAB_SHA.into(),
        size: 1,
        signature: None,
    };
    let held = |e: anyhow::Error| {
        assert!(format!("{e:#}").contains("fleet update f1"), "{e:#}");
    };
    held(
        db.issue_relay_command(
            &relay,
            update.clone(),
            Duration::from_secs(60),
            "uid 0",
            1,
            |_| {},
        )
        .unwrap_err(),
    );
    let rollout = row.rollout_row(Vec::new(), "uid 0", 1).unwrap();
    held(db.create_rollout("r", &rollout, "uid 0").unwrap_err());
    let target = TargetRow {
        release: VK_SHA.into(),
        version: X.into(),
        signature: None,
        set_at: 1,
        set_by: "uid 0".into(),
        rollout: None,
        held: None,
        nodes: Default::default(),
    };
    held(db.set_target(&target, None, "uid 0").unwrap_err());
    let e = db.remove_release(GITLAB_SHA, "uid 0", 1).unwrap_err();
    assert!(format!("{e:#}").contains("installs this release"), "{e:#}");
    // A second fleet update is refused too.
    held(
        db.create_fleet_update("f2", &row, "uid 0", || Ok(()))
            .unwrap_err(),
    );
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 2)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
    db.issue_relay_command(&relay, update, Duration::from_secs(60), "uid 0", 3, |_| {})
        .unwrap();
}

/// Steering is audited under the fleet update, and refused where its state does not allow it.
#[test]
fn steering_is_audited_and_checked() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    db.steer_fleet_update("f1", Action::Pause, "uid 7", 2)
        .unwrap();
    let e = db
        .steer_fleet_update("f1", Action::Pause, "uid 7", 3)
        .unwrap_err();
    assert!(format!("{e:#}").contains("is paused"), "{e:#}");
    db.steer_fleet_update("f1", Action::Resume, "uid 7", 4)
        .unwrap();
    let audit: Vec<String> = db
        .audits(None, 10)
        .unwrap()
        .into_iter()
        .map(|a| a.event)
        .collect();
    assert!(
        audit
            .iter()
            .any(|e| e.contains("started fleet update f1 to 0.200.0")),
        "{audit:?}"
    );
    assert!(
        audit
            .iter()
            .any(|e| e == "uid 7 paused the fleet update to 0.200.0"),
        "{audit:?}"
    );
    assert!(
        audit
            .iter()
            .any(|e| e == "uid 7 resumed the fleet update to 0.200.0"),
        "{audit:?}"
    );
}

/// The plan offers the newest version held, frozen with every member and the release each
/// kind behind is updated to; it says what stands in the way, and what it would do changes
/// its fingerprint.
#[test]
fn the_plan_offers_the_newest_version_and_says_what_blocks_it() {
    let (db, relay) = db_with_relay();
    let hub = crate::server::Hub::new(std::sync::Arc::new(db), None);
    let p = crate::fleet_update::preview(&hub).unwrap();
    assert_eq!(p.version.as_deref(), Some(X));
    assert_eq!(p.releases.gitlab.as_deref(), Some(GITLAB_SHA));
    // No node or registry behind: no release of theirs pinned.
    assert_eq!(
        (p.releases.vk.as_ref(), p.releases.registry.as_ref()),
        (None, None)
    );
    assert_eq!(p.relays.len(), 1);
    assert!(p.relays[0].behind && !p.relays[0].connected);
    // This test's hub does not update itself.
    assert!(
        p.blockers.iter().any(|b| b.starts_with("the hub: ")),
        "{:?}",
        p.blockers
    );
    let e = crate::fleet_update::start(&hub, "uid 0", X, None).unwrap_err();
    assert!(format!("{e:#}").starts_with("the hub: "), "{e:#}");
    let e = crate::fleet_update::start(&hub, "uid 0", OLD, None).unwrap_err();
    assert!(
        format!("{e:#}").contains("newest version the hub holds is 0.200.0"),
        "{e:#}"
    );
    hub.db
        .record_relay(
            &relay,
            RelayWrite::Inventory(gitlab::Inventory {
                version: X.into(),
                hostname: "relay-1".into(),
                ..gitlab::Inventory::default()
            }),
            1,
        )
        .unwrap();
    let again = crate::fleet_update::preview(&hub).unwrap();
    assert_ne!(again.fingerprint, p.fingerprint);
    assert_eq!(again.releases.gitlab, None);
}

/// A node enrolled in `db` reporting `vk` `version`.
fn enroll_node(db: &Db, version: &str) -> String {
    let (token, _) = db.create_token(Duration::from_secs(60), "u", 0).unwrap();
    let key = format!("a{}", db.nodes().unwrap().len());
    let crate::store::Enrollment::Enrolled { node_id } =
        db.enroll(&token, &key, "h", "peer p", 1).unwrap()
    else {
        panic!("not enrolled");
    };
    let mut inventory = vk_hub_proto::Inventory::default();
    inventory.versions.vk = version.into();
    db.record_inventory(&node_id, inventory, true, 1).unwrap();
    node_id
}

/// A node whose version cannot be ordered against the update's would refuse it once its turn
/// came: the plan says so before anything is updated.
#[test]
fn the_plan_is_blocked_by_a_node_that_would_refuse_its_version() {
    let (db, _) = db_with_relay();
    let ordered = enroll_node(&db, OLD);
    let candidate = enroll_node(&db, "0.200.0-rc.1");
    let hub = crate::server::Hub::new(std::sync::Arc::new(db), None);
    let p = crate::fleet_update::preview(&hub).unwrap();
    let refusals: Vec<&String> = p
        .blockers
        .iter()
        .filter(|b| b.contains("cannot be ordered"))
        .collect();
    assert_eq!(refusals.len(), 1, "{:?}", p.blockers);
    assert!(
        refusals[0].contains(crate::rollout::short_id(&candidate)),
        "{refusals:?}"
    );
    assert!(!refusals[0].contains(crate::rollout::short_id(&ordered)));
}

/// The node rollout is never given a node on the version or newer, offline or not: it would
/// go back.
#[test]
fn a_node_on_a_newer_version_is_left_out_of_the_rollout() {
    let (db, relay) = db_with_relay();
    let old = enroll_node(&db, OLD);
    let newer = enroll_node(&db, "0.201.0");
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.relays[0].status = MemberStatus::Verified { at: 0 };
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Nodes;
    row.nodes = vec![member(&old), member(&newer)];
    row.nodes[1].from = Some("0.201.0".into());
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let connected = |id: &str| id != newer;
    db.advance_fleet_update("f1", 10, 0, &hub_on(X, None), &connected)
        .unwrap();
    let rollouts = db.rollouts().unwrap();
    assert_eq!(rollouts.len(), 1);
    let nodes: Vec<&str> = rollouts[0].1.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(nodes, [old.as_str()]);
}

/// A fleet update does not start beside an update already under way, nor over members other
/// than, or on other versions than, those it froze.
#[test]
fn a_fleet_update_starts_only_over_what_it_froze() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    let update = gitlab::Operation::Update {
        version: X.into(),
        sha256: GITLAB_SHA.into(),
        size: 1,
        signature: None,
    };
    db.issue_relay_command(&relay, update, Duration::from_secs(60), "uid 0", 0, |_| {})
        .unwrap();
    let e = db
        .create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap_err();
    assert!(format!("{e:#}").contains("update under way"), "{e:#}");

    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    db.record_relay(
        &relay,
        RelayWrite::Inventory(gitlab::Inventory {
            version: X.into(),
            hostname: "relay-1".into(),
            ..gitlab::Inventory::default()
        }),
        1,
    )
    .unwrap();
    let e = db
        .create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap_err();
    assert!(format!("{e:#}").contains("changed since"), "{e:#}");
    let node = enroll_node(&db, OLD);
    row.relays[0].from = Some(X.into());
    let e = db
        .create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap_err();
    assert!(format!("{e:#}").contains("changed since"), "{e:#}");
    row.nodes = vec![member(&node)];
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
}

/// While a fleet update holds, the target can be neither cleared nor retried.
#[test]
fn a_fleet_update_holds_the_target_too() {
    let (db, relay) = db_with_relay();
    let target = TargetRow {
        release: VK_SHA.into(),
        version: X.into(),
        signature: None,
        set_at: 1,
        set_by: "uid 0".into(),
        rollout: None,
        held: None,
        nodes: Default::default(),
    };
    db.set_target(&target, None, "uid 0").unwrap();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    for e in [
        db.clear_target("uid 0", 2).map(drop).unwrap_err(),
        db.retry_target(None, "uid 0", 2).map(drop).unwrap_err(),
    ] {
        assert!(format!("{e:#}").contains("fleet update f1"), "{e:#}");
    }
    assert!(db.target().unwrap().is_some());
}

/// Members that have reported no version are counted as unknown, not as behind, and block a
/// start.
#[test]
fn a_member_with_no_version_is_unknown_not_behind() {
    let (db, _) = db_with_relay();
    let (token, _) = db
        .create_token_for(TokenKind::Gitlab, Duration::from_secs(60), None, "uid 0", 0)
        .unwrap();
    db.enroll_relay(&token, &"cd".repeat(32), "relay-2", "uid 0", 0)
        .unwrap();
    let hub = crate::server::Hub::new(std::sync::Arc::new(db), None);
    let p = crate::fleet_update::preview(&hub).unwrap();
    let quiet = p.relays.iter().find(|c| c.hostname == "relay-2").unwrap();
    assert!(quiet.unknown() && !quiet.behind);
    assert_eq!((p.behind(), p.unknown()), (2, 1));
    assert!(
        p.blockers
            .iter()
            .any(|b| b == "relay relay-2 has not reported its version"),
        "{:?}",
        p.blockers
    );
    let text = crate::fleet_update::render_preview(&p);
    assert!(text.contains("version unknown"), "{text}");
}

/// The hub is not asked to update itself for a fleet update paused or aborted since the
/// attempt was recorded.
#[test]
fn a_paused_fleet_update_asks_nothing_of_the_hub() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Updating {
        command: "attempt-1".into(),
        since: 0,
    };
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    db.steer_fleet_update("f1", Action::Pause, "uid 7", 1)
        .unwrap();
    let hub = std::sync::Arc::new(crate::server::Hub::new(std::sync::Arc::new(db), None));
    assert!(!super::super::plan::dispatch_hub(&hub, "f1", "attempt-1", HUB_SHA).unwrap());
    let (_, stored) = hub.db.fleet_update_holding().unwrap().unwrap();
    assert!(
        matches!(&stored.hub.status, MemberStatus::Updating { command, .. } if command == "attempt-1"),
        "{:?}",
        stored.hub.status
    );
}

/// Node `id` reports itself ready, with a managed runner: a rollout updates it.
fn ready(db: &Db, id: &str) {
    let report = vk_hub_proto::Report {
        state: Some(vk_hub_proto::NodeState::Ready),
        runner: Some(vk_hub_proto::RunnerMode::Managed),
        ..vk_hub_proto::Report::default()
    };
    db.record_report(id, report, 2).unwrap();
}

/// A plan stepped into its node phase, its rollout started and dispatched by the rollout
/// driver: the plan's ID and the node's.
fn nodes_dispatched(db: &Db, relay: &str) -> (String, String) {
    let node = enroll_node(db, OLD);
    ready(db, &node);
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(relay)];
    row.relays[0].status = MemberStatus::Verified { at: 0 };
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Nodes;
    row.nodes = vec![member(&node)];
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub_on(X, None), &connected)
        .unwrap();
    let (rollout, _) = db.rollouts().unwrap().remove(0);
    let (_, issued) = db
        .advance_rollout(&rollout, 10, 0, &|_: &str| true)
        .unwrap();
    assert_eq!(issued, std::slice::from_ref(&node));
    ("f1".into(), node)
}

/// An abort right after the rollout dispatched a node's update, before the plan's next step
/// saw it, still holds every other update back until that update ends.
#[test]
fn an_abort_before_the_next_step_holds_while_a_node_updates() {
    let (db, relay) = db_with_relay();
    let (id, _) = nodes_dispatched(&db, &relay);
    db.steer_fleet_update(&id, Action::Abort, "uid 7", 11)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
}

/// A plan of a later format keeps its rollout and its releases: this hub neither drives that
/// rollout nor removes a release it installs.
#[test]
fn a_plan_of_a_later_format_keeps_its_rollout_and_releases() {
    let (db, _) = db_with_relay();
    let node = enroll_node(&db, OLD);
    ready(&db, &node);
    let rollout = plan(&[], &[], &[])
        .rollout_row(
            vec![(node.clone(), "h".into(), "p".into(), Some(OLD.into()))],
            "fleet update",
            1,
        )
        .unwrap();
    db.create_rollout("r9", &rollout, "uid 0").unwrap();
    let later = serde_json::json!({
        "format": FORMAT + 1, "version": X, "created_at": 1, "created_by": "uid 0",
        "state": {"state": "rolling_out"}, "phase": "beyond", "rollout": "r9",
        "releases": {"vk": VK_SHA},
    });
    db.insert_raw_fleet_update("f9", &serde_json::to_vec(&later).unwrap());
    let (changed, issued) = db.advance_rollout("r9", 10, 0, &|_: &str| true).unwrap();
    assert!(!changed && issued.is_empty(), "{issued:?}");
    let e = db.remove_release(VK_SHA, "uid 0", 11).unwrap_err();
    assert!(format!("{e:#}").contains("installs this release"), "{e:#}");
    let e = db
        .steer_rollout("r9", crate::rollout::RolloutAction::Abort, "uid 0", 12)
        .unwrap_err();
    assert!(format!("{e:#}").contains("fleet update f9"), "{e:#}");
}

/// An accepted relay update its relay no longer reports under way, its final answer lost,
/// neither blocks a fleet update's start nor keeps an aborted one's hold.
#[test]
fn an_update_its_relay_no_longer_reports_ends_the_hold() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let connected = |_: &str| true;
    let hub = hub_on(X, None);
    db.advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let ack = vk_hub_proto::CommandAck {
        id: command,
        outcome: Outcome::Accepted,
    };
    db.record_relay_ack(&relay, &ack, 11).unwrap();
    db.record_relay(&relay, RelayWrite::Report(gitlab::Report::default()), 12)
        .unwrap();
    assert_eq!(db.updates_under_way(13).unwrap(), Vec::<String>::new());
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 13)
        .unwrap();
    let late = 14 + UPDATE_WAIT.as_secs();
    db.advance_fleet_update("f1", late, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
}

/// A relay's update command gone from the hub is said so, and pauses the plan.
#[test]
fn a_relay_command_gone_pauses() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.relays[0].status = MemberStatus::Updating {
        command: "c-gone".into(),
        since: 0,
    };
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub_on(X, None), &connected)
        .unwrap();
    let (_, stored) = db.fleet_update_holding().unwrap().unwrap();
    assert!(
        paused_for(&stored).contains("command is gone"),
        "{stored:?}"
    );
}

/// A release added while a fleet update starts — a newer version, or a second build of one it
/// installs — makes it start over what it no longer shows.
#[test]
fn a_release_added_since_the_plan_was_shown_refuses_the_start() {
    let release = |version: &str, program: &str| ReleaseRow {
        version: version.into(),
        size: 1,
        signature: None,
        program: Some(program.into()),
        added_at: 0,
        added_by: "uid 0".into(),
    };
    for (sha, added) in [
        ("5".repeat(64), release("0.201.0", "vk-hub")),
        ("6".repeat(64), release(X, "vk-gitlab")),
    ] {
        let (db, relay) = db_with_relay();
        let mut row = plan(&[], &[], &[]);
        row.relays = vec![member(&relay)];
        db.add_release(&sha, &added, "uid 0").unwrap();
        let e = db
            .create_fleet_update("f1", &row, "uid 0", || Ok(()))
            .unwrap_err();
        assert!(format!("{e:#}").contains("changed since"), "{e:#}");
    }
}

/// A pinned build removed and added again under another program, while another build became
/// the only one of the program it was pinned for, refuses the start: the plan would install
/// a release other than the one shown.
#[test]
fn a_pinned_build_moved_to_another_program_refuses_the_start() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    let release = |version: &str, program: &str| ReleaseRow {
        version: version.into(),
        size: 1,
        signature: None,
        program: Some(program.into()),
        added_at: 0,
        added_by: "uid 0".into(),
    };
    assert!(db.remove_release(GITLAB_SHA, "uid 0", 1).unwrap());
    db.add_release(GITLAB_SHA, &release(OLD, "vk-hub"), "uid 0")
        .unwrap();
    db.add_release(&"6".repeat(64), &release(X, "vk-gitlab"), "uid 0")
        .unwrap();
    let e = db
        .create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap_err();
    assert!(format!("{e:#}").contains("changed since"), "{e:#}");
}

/// A registry enrolled in `db` reporting `version`, taking updates.
fn enroll_registry(db: &Db, version: &str) -> String {
    let (token, _) = db
        .create_token_for(
            TokenKind::Registry,
            Duration::from_secs(60),
            None,
            "uid 0",
            0,
        )
        .unwrap();
    let crate::store::RegistryEnrollment::Enrolled { id } = db
        .enroll_registry(&token, &"cd".repeat(32), "reg-1", "uid 0", 0)
        .unwrap()
    else {
        panic!("not enrolled");
    };
    let inventory = vk_hub_proto::registry::Inventory {
        hostname: "reg-1".into(),
        version: version.into(),
        allow: vec![vk_hub_proto::registry::ALLOW_UPDATE.into()],
        ..Default::default()
    };
    db.record_registry(&id, crate::store::RegistryWrite::Inventory(inventory), 1)
        .unwrap();
    id
}

/// A registry passes the phase barrier only on a heartbeat of its live session, which follows
/// the version that session reported.
#[test]
fn a_registry_passes_the_barrier_on_its_current_session_alone() {
    let (db, _) = db_with_relay();
    let id = enroll_registry(&db, X);
    let heartbeat = || crate::store::RegistryWrite::Heartbeat(Default::default());
    let report = || crate::store::RegistryWrite::Report(Default::default());
    db.record_registry_session(&id, Some(1), "i1", 2, 2, || true)
        .unwrap();
    for write in [report(), heartbeat()] {
        assert!(
            db.record_registry_from_session(&id, write, 5, Some(1))
                .unwrap()
        );
    }
    let mut row = plan(&[], &[], &[]);
    row.registries = vec![member(&id)];
    row.registries[0].from = Some(X.into());
    row.registries[0].status = MemberStatus::Verified { at: 5 };
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Registries;
    db.insert_raw_fleet_update("f1", &serde_json::to_vec(&row).unwrap());
    let hub = hub_on(X, None);
    // Its new session is open, and not yet recorded: nothing of the last one counts.
    db.advance_fleet_update("f1", 11, 0, &hub, &live(&[(&id, 2)]))
        .unwrap();
    let (_, stored) = db.fleet_update_holding().unwrap().unwrap();
    assert_eq!(stored.phase, Phase::Registries, "{stored:?}");
    db.record_registry_session(&id, Some(2), "i2", 2, 10, || true)
        .unwrap();
    let inventory = vk_hub_proto::registry::Inventory {
        hostname: "reg-1".into(),
        version: X.into(),
        ..Default::default()
    };
    for write in [crate::store::RegistryWrite::Inventory(inventory), report()] {
        assert!(
            db.record_registry_from_session(&id, write, 11, Some(2))
                .unwrap()
        );
    }
    // The last session's heartbeat, late, is not stored.
    assert!(
        !db.record_registry_from_session(&id, heartbeat(), 12, Some(1))
            .unwrap()
    );
    db.advance_fleet_update("f1", 13, 0, &hub, &live(&[(&id, 2)]))
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
    assert!(
        db.record_registry_from_session(&id, heartbeat(), 14, Some(2))
            .unwrap()
    );
    db.advance_fleet_update("f1", 15, 0, &hub, &live(&[(&id, 2)]))
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
}

/// A relay update the hub refused, as the relay came back on the version, that the relay then
/// reports done: on resume the relay passes only on a heartbeat after that report, so the
/// registries wait.
#[test]
fn a_resume_waits_for_a_heartbeat_after_a_refused_update_finished() {
    let (db, relay) = db_with_relay();
    let registry = enroll_registry(&db, OLD);
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.registries = vec![member(&registry)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let sent = db
        .take_relay_commands(&relay, std::slice::from_ref(&command), 11)
        .unwrap();
    assert_eq!(sent.len(), 1);
    let inventory = gitlab::Inventory {
        version: X.into(),
        hostname: "relay-1".into(),
        system_id: "s_0123456789ab".into(),
        allow: vec![gitlab::ALLOW_UPDATE.into()],
        ..gitlab::Inventory::default()
    };
    db.record_relay(&relay, RelayWrite::Inventory(inventory), 12)
        .unwrap();
    let heartbeat = || RelayWrite::Heartbeat(gitlab::Heartbeat::default());
    db.record_relay(&relay, heartbeat(), 13).unwrap();
    // Sent again on the version it updates to: the hub refuses it, and the plan pauses.
    assert!(
        db.take_relay_commands(&relay, std::slice::from_ref(&command), 14)
            .unwrap()
            .is_empty()
    );
    db.advance_fleet_update("f1", 15, 0, &hub, &connected)
        .unwrap();
    let (_, stored) = db.fleet_update_holding().unwrap().unwrap();
    assert_eq!(stored.state.name(), "paused", "{stored:?}");
    let ack = vk_hub_proto::CommandAck {
        id: command,
        outcome: Outcome::Done,
    };
    assert!(db.record_relay_ack(&relay, &ack, 16).unwrap());
    db.advance_fleet_update("f1", 17, 0, &hub, &connected)
        .unwrap();
    db.steer_fleet_update("f1", Action::Resume, "uid 0", 18)
        .unwrap();
    db.advance_fleet_update("f1", 19, 0, &hub, &connected)
        .unwrap();
    assert!(db.registry_commands(&registry).unwrap().is_empty());
    db.record_relay(&relay, heartbeat(), 20).unwrap();
    db.advance_fleet_update("f1", 21, 0, &hub, &connected)
        .unwrap();
    assert_eq!(db.registry_commands(&registry).unwrap().len(), 1);
}

/// Of two fleet updates started in the same second, the one that holds is listed first.
#[test]
fn the_fleet_update_that_holds_is_listed_first() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    let aborted = PlanRow {
        state: PlanState::Aborted {
            reason: "aborted by uid 7".into(),
        },
        ..row.clone()
    };
    db.insert_raw_fleet_update("ff", &serde_json::to_vec(&aborted).unwrap());
    db.insert_raw_fleet_update("00", &serde_json::to_vec(&row).unwrap());
    assert_eq!(db.fleet_updates().unwrap()[0].0, "00");
}

/// A relay's or registry's update accepted, and not yet followed by a report, is under way:
/// the peer reports an update only after accepting it. A later report that does not name it
/// ends that.
#[test]
fn an_accepted_update_awaiting_its_report_is_under_way() {
    let (db, relay) = db_with_relay();
    let registry = enroll_registry(&db, OLD);
    let relay_update = gitlab::Operation::Update {
        version: X.into(),
        sha256: GITLAB_SHA.into(),
        size: 1,
        signature: None,
    };
    let registry_update = vk_hub_proto::registry::Operation::Update {
        version: X.into(),
        sha256: REGISTRY_SHA.into(),
        size: 1,
        signature: None,
    };
    let to_relay = db
        .issue_relay_command(
            &relay,
            relay_update,
            Duration::from_secs(60),
            "uid 0",
            1,
            |_| {},
        )
        .unwrap();
    let to_registry = db
        .issue_registry_command(
            &registry,
            registry_update,
            Duration::from_secs(60),
            "uid 0",
            1,
        )
        .unwrap();
    // Reports from before the acceptance tell nothing of the update.
    db.record_relay(&relay, RelayWrite::Report(gitlab::Report::default()), 2)
        .unwrap();
    let registry_report = || crate::store::RegistryWrite::Report(Default::default());
    db.record_registry(&registry, registry_report(), 2).unwrap();
    let accepted = |id: String| vk_hub_proto::CommandAck {
        id,
        outcome: Outcome::Accepted,
    };
    db.record_relay_ack(&relay, &accepted(to_relay.id), 3)
        .unwrap();
    db.record_registry_ack(&registry, &accepted(to_registry.id), 3)
        .unwrap();
    assert_eq!(db.updates_under_way(4).unwrap().len(), 2);
    db.record_relay(&relay, RelayWrite::Report(gitlab::Report::default()), 5)
        .unwrap();
    db.record_registry(&registry, registry_report(), 5).unwrap();
    assert_eq!(db.updates_under_way(6).unwrap(), Vec::<String>::new());
}

/// A node back in a new session counts only on what that session reports: the version and
/// state its previous session reported may predate a rollback, from the moment the new session
/// opens, before the hub has recorded it.
#[test]
fn a_reconnected_node_counts_only_on_its_new_session() {
    let (db, _) = db_with_relay();
    let node = enroll_node(&db, X);
    let mut inventory = vk_hub_proto::Inventory::default();
    inventory.versions.vk = X.into();
    let report = vk_hub_proto::Report {
        state: Some(vk_hub_proto::NodeState::Ready),
        ..vk_hub_proto::Report::default()
    };
    let steering = vk_hub_proto::STEERING;
    let session = |s: u64, now: u64| {
        db.record_node_session(&node, Some(s), "inc", steering, None, now, || true)
            .unwrap();
    };
    let reports = |s: u64, now: u64| {
        db.record_session_inventory(&node, Some(s), inventory.clone(), true, now)
            .unwrap();
        db.record_session_report(&node, Some(s), report.clone(), now)
            .unwrap();
    };
    session(1, 2);
    reports(1, 2);
    let mut row = plan(&[], &[], &[]);
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Nodes;
    row.nodes = vec![member(&node)];
    row.nodes[0].from = Some(X.into());
    db.insert_raw_fleet_update("f1", &serde_json::to_vec(&row).unwrap());
    let hub = hub_on(X, None);
    let running = || {
        let (_, stored) = db.fleet_update_holding().unwrap().unwrap();
        assert_eq!(stored.state, PlanState::Running, "{stored:?}");
    };
    // Session 2 is live, and not yet recorded.
    db.advance_fleet_update("f1", 3, 0, &hub, &live(&[(&node, 2)]))
        .unwrap();
    running();
    session(2, 3);
    db.advance_fleet_update("f1", 4, 0, &hub, &live(&[(&node, 2)]))
        .unwrap();
    running();
    // What session 1 sends now is not stored.
    reports(1, 5);
    db.advance_fleet_update("f1", 6, 0, &hub, &live(&[(&node, 2)]))
        .unwrap();
    running();
    reports(2, 7);
    db.advance_fleet_update("f1", 8, 0, &hub, &live(&[(&node, 2)]))
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
}

/// A node's ack from a session superseded since is not stored, nor answered: the node sends it
/// again in its current one.
#[test]
fn a_superseded_session_s_ack_is_not_stored() {
    let (db, _) = db_with_relay();
    let node = enroll_node(&db, OLD);
    let steering = vk_hub_proto::STEERING;
    for s in [1, 2] {
        db.record_node_session(&node, Some(s), "inc", steering, None, 2, || true)
            .unwrap();
    }
    let command = db
        .issue_command(
            &node,
            vk_hub_proto::Operation::Drain,
            Duration::from_secs(60),
            "uid 0",
            3,
        )
        .unwrap();
    let ack = vk_hub_proto::CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Done,
    };
    assert_eq!(
        db.record_session_ack(&node, Some(1), &ack, 4).unwrap(),
        None
    );
    assert_eq!(db.node_commands(&node).unwrap()[0].outcome, None);
    assert_eq!(
        db.record_session_ack(&node, Some(2), &ack, 5).unwrap(),
        Some(true)
    );
}

/// A fleet update's rollout, ended, is not deleted before the fleet update takes its outcome
/// in; once the fleet update ends, it is.
#[test]
fn a_rollout_is_kept_until_its_fleet_update_took_it_in() {
    let (db, _) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    let mut rollout = row.rollout_row(Vec::new(), "fleet update", 1).unwrap();
    rollout.state = RolloutState::Done;
    db.create_rollout("ab12", &rollout, "uid 0").unwrap();
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Nodes;
    row.rollout = Some("ab12".into());
    db.insert_raw_fleet_update("f1", &serde_json::to_vec(&row).unwrap());
    let delete = || db.delete_rollout("ab12", crate::rollout::DeleteRule::Ended, "uid 0", 2);
    let e = delete().unwrap_err();
    assert!(format!("{e:#}").contains("fleet update f1"), "{e:#}");
    row.state = PlanState::Aborted {
        reason: "aborted by uid 0".into(),
    };
    db.insert_raw_fleet_update("f1", &serde_json::to_vec(&row).unwrap());
    assert!(delete().unwrap().is_some());
}

/// A relay gone offline while downloading its update holds an aborted plan and a new one's
/// start back only for as long as an update may take: then the plan forgets it, and says so.
#[test]
fn a_relay_gone_during_its_update_holds_updates_back_for_a_while_only() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    db.advance_fleet_update("f1", 10, 0, &hub, &|_: &str| true)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let ack = vk_hub_proto::CommandAck {
        id: command.clone(),
        outcome: Outcome::Accepted,
    };
    db.record_relay_ack(&relay, &ack, 11).unwrap();
    let report = gitlab::Report {
        update: Some(vk_hub_proto::UpdateProgress {
            command,
            version: X.into(),
            sha256: GITLAB_SHA.into(),
            phase: vk_hub_proto::UpdatePhase::Downloading,
            message: None,
        }),
        ..gitlab::Report::default()
    };
    db.record_relay(&relay, RelayWrite::Report(report), 12)
        .unwrap();
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 13)
        .unwrap();
    let offline = |_: &str| false;
    let late = 12 + UPDATE_WAIT.as_secs();
    for now in [late, late] {
        db.advance_fleet_update("f1", now, 0, &hub, &offline)
            .unwrap();
    }
    assert!(db.fleet_update_holding().unwrap().is_some());
    assert_eq!(db.updates_under_way(late).unwrap().len(), 1);
    for now in [late + 1, late + 2] {
        db.advance_fleet_update("f1", now, 0, &hub, &offline)
            .unwrap();
    }
    assert!(db.fleet_update_holding().unwrap().is_none());
    assert_eq!(
        db.updates_under_way(late + 2).unwrap(),
        Vec::<String>::new()
    );
}

/// The node rollout of a fleet update moves on from a canary only on what that canary's live
/// session reported: done, on the release and ready, but offline or not yet reported since it
/// reconnected, it waits.
#[test]
fn a_canary_counts_only_on_its_live_session() {
    let (db, relay) = db_with_relay();
    let (_, node) = nodes_dispatched(&db, &relay);
    let (rollout, _) = db.rollouts().unwrap().remove(0);
    let steering = vk_hub_proto::STEERING;
    db.record_node_session(&node, Some(1), "inc", steering, None, 11, || true)
        .unwrap();
    let NodeStatus::Updating { command, .. } =
        &db.rollout(&rollout).unwrap().unwrap().nodes[0].status
    else {
        panic!("not updating");
    };
    let ack = vk_hub_proto::CommandAck {
        id: command.clone(),
        outcome: Outcome::Done,
    };
    db.record_session_ack(&node, Some(1), &ack, 12).unwrap();
    let mut inventory = vk_hub_proto::Inventory::default();
    inventory.versions.vk = X.into();
    inventory.versions.vk_sha256 = Some(VK_SHA.into());
    db.record_session_inventory(&node, Some(1), inventory, true, 12)
        .unwrap();
    let report = vk_hub_proto::Report {
        state: Some(vk_hub_proto::NodeState::Ready),
        runner: Some(vk_hub_proto::RunnerMode::Managed),
        ..vk_hub_proto::Report::default()
    };
    db.record_session_report(&node, Some(1), report, 12)
        .unwrap();
    let status = |db: &Db| {
        db.rollout(&rollout).unwrap().unwrap().nodes[0]
            .status
            .name()
    };
    for sessions in [live(&[]), live(&[(&node, 2)])] {
        db.advance_rollout(&rollout, 13, 0, &sessions).unwrap();
        assert_eq!(status(&db), "updating");
    }
    db.advance_rollout(&rollout, 14, 0, &live(&[(&node, 1)]))
        .unwrap();
    assert_eq!(status(&db), "succeeded");
}

/// A relay update not yet taken when its plan is aborted, or when its relay stayed away past
/// [`UPDATE_WAIT`], expires: it is never delivered after, and holds nothing back.
#[test]
fn an_update_not_taken_is_never_delivered_once_given_up() {
    for abort in [true, false] {
        let (db, relay) = db_with_relay();
        let mut row = plan(&[], &[], &[]);
        row.relays = vec![member(&relay)];
        row.hub.status = MemberStatus::Verified { at: 0 };
        row.phase = Phase::Relays;
        db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
            .unwrap();
        let hub = hub_on(X, None);
        db.advance_fleet_update("f1", 10, 0, &hub, &|_: &str| true)
            .unwrap();
        assert_eq!(db.pending_relay_commands(&relay, 11).unwrap().len(), 1);
        let offline = |_: &str| false;
        let end = if abort {
            db.steer_fleet_update("f1", Action::Abort, "uid 7", 11)
                .unwrap();
            12
        } else {
            // Timed out, then away for as long again.
            let late = 11 + UPDATE_WAIT.as_secs();
            db.advance_fleet_update("f1", late, 0, &hub, &offline)
                .unwrap();
            assert_eq!(db.pending_relay_commands(&relay, late).unwrap().len(), 1);
            late + UPDATE_WAIT.as_secs()
        };
        db.advance_fleet_update("f1", end, 0, &hub, &offline)
            .unwrap();
        assert_eq!(db.pending_relay_commands(&relay, end).unwrap(), []);
        assert_eq!(db.updates_under_way(end).unwrap(), Vec::<String>::new());
        if abort {
            assert!(db.fleet_update_holding().unwrap().is_none());
        }
    }
}

/// A registry's update accepted under a hub that counted no reports is under way until the
/// registry's first report since; a report stored before it says nothing of it.
#[test]
fn an_update_accepted_before_the_hub_counted_reports_waits_for_one() {
    let (db, _) = db_with_relay();
    let registry = enroll_registry(&db, OLD);
    db.record_registry(
        &registry,
        crate::store::RegistryWrite::Report(Default::default()),
        2,
    )
    .unwrap();
    let update = vk_hub_proto::registry::Operation::Update {
        version: X.into(),
        sha256: REGISTRY_SHA.into(),
        size: 1,
        signature: None,
    };
    let command = db
        .issue_registry_command(&registry, update, Duration::from_secs(60), "uid 0", 3)
        .unwrap();
    let ack = vk_hub_proto::CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Accepted,
    };
    db.record_registry_ack(&registry, &ack, 4).unwrap();
    // As the older hub left them: no count on either.
    db.edit_registry(&registry, |r| r.reports = 0).unwrap();
    db.edit_registry_command(&registry, &command.id, |c| c.accepted_after = None)
        .unwrap();
    assert_eq!(db.updates_under_way(5).unwrap().len(), 1);
    db.record_registry(
        &registry,
        crate::store::RegistryWrite::Report(Default::default()),
        6,
    )
    .unwrap();
    assert_eq!(db.updates_under_way(7).unwrap(), Vec::<String>::new());
}

/// A registry's session superseded since stores nothing more: a late report would make the
/// update the current session accepted look over.
#[test]
fn a_superseded_registry_session_stores_nothing() {
    let (db, _) = db_with_relay();
    let registry = enroll_registry(&db, OLD);
    for s in [1, 2] {
        db.record_registry_session(&registry, Some(s), "i", 2, 2, || true)
            .unwrap();
    }
    let update = vk_hub_proto::registry::Operation::Update {
        version: X.into(),
        sha256: REGISTRY_SHA.into(),
        size: 1,
        signature: None,
    };
    let command = db
        .issue_registry_command(&registry, update, Duration::from_secs(60), "uid 0", 3)
        .unwrap();
    let ack = vk_hub_proto::CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Accepted,
    };
    assert_eq!(
        db.record_registry_session_ack(&registry, Some(1), &ack, 4)
            .unwrap(),
        crate::store::AckStored::Superseded
    );
    assert_eq!(
        db.record_registry_session_ack(&registry, Some(2), &ack, 4)
            .unwrap(),
        crate::store::AckStored::Now
    );
    let report = crate::store::RegistryWrite::Report(Default::default());
    assert!(
        !db.record_registry_from_session(&registry, report, 5, Some(1))
            .unwrap()
    );
    assert_eq!(db.updates_under_way(6).unwrap().len(), 1);
}

/// A node that took its update and never came back holds a fleet update's start back only for
/// as long as an update may take, from the later of its last message and its acceptance.
#[test]
fn a_node_gone_after_taking_its_update_holds_for_a_while_only() {
    let (db, _) = db_with_relay();
    let node = enroll_node(&db, OLD);
    let update = crate::ops::update_operation(
        &db.release(VK_SHA)
            .unwrap()
            .map(|row| crate::store::Release {
                sha256: VK_SHA.into(),
                row,
            })
            .unwrap(),
        false,
        None,
    );
    let command = db
        .issue_command(&node, update, Duration::from_secs(60), "uid 0", 2)
        .unwrap();
    let ack = vk_hub_proto::CommandAck {
        id: command.id,
        outcome: Outcome::Accepted,
    };
    // Last heard from at its enrollment, at 1; its acceptance, much later, counts as heard.
    let accepted = 2 + UPDATE_WAIT.as_secs();
    db.record_ack(&node, &ack, accepted).unwrap();
    assert_eq!(db.updates_under_way(accepted + 1).unwrap().len(), 1);
    let gone = accepted + UPDATE_WAIT.as_secs();
    assert_eq!(db.updates_under_way(gone).unwrap().len(), 1);
    assert_eq!(
        db.updates_under_way(gone + 1).unwrap(),
        Vec::<String>::new()
    );
}

/// A relay update a session took to send just before an abort expired it may still have been
/// taken: the aborted plan holds until the relay answers it, and the command, sent again, goes
/// with the expiry the abort gave it. One not taken by then is never sent.
#[test]
fn an_update_sent_as_an_abort_expires_it_holds_until_answered() {
    for (outcome, holds) in [(Outcome::Accepted, true), (Outcome::Expired, false)] {
        let (db, relay) = db_with_relay();
        let mut row = plan(&[], &[], &[]);
        row.relays = vec![member(&relay)];
        row.hub.status = MemberStatus::Verified { at: 0 };
        row.phase = Phase::Relays;
        db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
            .unwrap();
        let hub = hub_on(X, None);
        let connected = |_: &str| true;
        db.advance_fleet_update("f1", 10, 0, &hub, &connected)
            .unwrap();
        let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
        let sent = db
            .take_relay_commands(&relay, std::slice::from_ref(&command), 11)
            .unwrap();
        assert_eq!(sent.len(), 1);
        db.steer_fleet_update("f1", Action::Abort, "uid 7", 12)
            .unwrap();
        db.advance_fleet_update("f1", 13, 0, &hub, &connected)
            .unwrap();
        assert!(db.fleet_update_holding().unwrap().is_some());
        let again = db
            .take_relay_commands(&relay, std::slice::from_ref(&command), 14)
            .unwrap();
        assert!(again[0].expires_at <= 12, "{again:?}");
        let ack = vk_hub_proto::CommandAck {
            id: command.clone(),
            outcome,
        };
        db.record_relay_ack(&relay, &ack, 15).unwrap();
        db.advance_fleet_update("f1", 16, 0, &hub, &connected)
            .unwrap();
        assert_eq!(db.fleet_update_holding().unwrap().is_some(), holds);
    }
    // Expired by the abort before any session took it: never sent.
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    db.advance_fleet_update("f1", 10, 0, &hub_on(X, None), &|_: &str| true)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 11)
        .unwrap();
    assert_eq!(db.take_relay_commands(&relay, &[command], 12).unwrap(), []);
}

/// An aborted plan whose relay keeps its connection up but sends nothing — no heartbeat,
/// report or answer — for [`UPDATE_WAIT`] holds updates back no longer.
#[test]
fn an_aborted_plan_is_released_by_silence_even_in_session() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let ack = vk_hub_proto::CommandAck {
        id: command,
        outcome: Outcome::Accepted,
    };
    db.record_relay_ack(&relay, &ack, 11).unwrap();
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 12)
        .unwrap();
    // Timed out, kept for its command.
    let late = 11 + UPDATE_WAIT.as_secs() + 1;
    db.advance_fleet_update("f1", late, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
    db.advance_fleet_update("f1", late + 1, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
}

/// A node an aborted plan's rollout was updating keeps its end in the plan, and the rollout is
/// kept until the plan took it.
#[test]
fn an_aborted_plan_takes_in_its_last_node_s_end() {
    let (db, relay) = db_with_relay();
    let (id, node) = nodes_dispatched(&db, &relay);
    let (rollout, _) = db.rollouts().unwrap().remove(0);
    db.steer_fleet_update(&id, Action::Abort, "uid 7", 11)
        .unwrap();
    let NodeStatus::Updating { command, .. } =
        &db.rollout(&rollout).unwrap().unwrap().nodes[0].status
    else {
        panic!("not updating");
    };
    let ack = vk_hub_proto::CommandAck {
        id: command.clone(),
        outcome: Outcome::Done,
    };
    db.record_ack(&node, &ack, 12).unwrap();
    let mut inventory = vk_hub_proto::Inventory::default();
    inventory.versions.vk = X.into();
    inventory.versions.vk_sha256 = Some(VK_SHA.into());
    db.record_inventory(&node, inventory, true, 12).unwrap();
    ready(&db, &node);
    db.advance_rollout(&rollout, 13, 0, &|_: &str| true)
        .unwrap();
    assert_eq!(
        db.rollout(&rollout).unwrap().unwrap().nodes[0]
            .status
            .name(),
        "succeeded"
    );
    let delete = || db.delete_rollout(&rollout, crate::rollout::DeleteRule::Ended, "uid 0", 14);
    let e = delete().unwrap_err();
    assert!(format!("{e:#}").contains("fleet update f1"), "{e:#}");
    db.advance_fleet_update(&id, 14, 0, &hub_on(X, None), &|_: &str| true)
        .unwrap();
    let plan = db
        .fleet_updates()
        .unwrap()
        .into_iter()
        .find(|(i, _)| *i == id)
        .unwrap()
        .1;
    assert!(
        plan.nodes[0].status.verified(),
        "{:?}",
        plan.nodes[0].status
    );
    assert!(delete().unwrap().is_some());
}

/// A heartbeat from a session superseded since stores nothing: neither its figures nor the
/// time it was heard.
#[test]
fn a_superseded_node_session_s_heartbeat_is_not_stored() {
    let db = Db::open_memory().unwrap();
    let node = enroll_node(&db, OLD);
    let steering = vk_hub_proto::STEERING;
    for s in [1, 2] {
        db.record_node_session(&node, Some(s), "inc", steering, None, 2, || true)
            .unwrap();
    }
    db.record_session_heartbeat(&node, Some(1), vk_hub_proto::Heartbeat::default(), 5)
        .unwrap();
    let row = db.node(&node).unwrap().unwrap();
    assert_eq!((row.heartbeat, row.last_seen), (None, Some(2)));
    db.record_session_heartbeat(&node, Some(2), vk_hub_proto::Heartbeat::default(), 6)
        .unwrap();
    assert_eq!(db.node(&node).unwrap().unwrap().last_seen, Some(6));
}

/// With a recorded issue-time version, delivery waits for the node's current inventory.
/// The original version or a version below the target permits delivery.
#[test]
fn an_update_is_never_sent_to_a_node_that_moved_on() {
    let (db, _) = db_with_relay();
    let release = db
        .release(VK_SHA)
        .unwrap()
        .map(|row| crate::store::Release {
            sha256: VK_SHA.into(),
            row,
        })
        .unwrap();
    let steering = vk_hub_proto::STEERING;
    let inventory = |vk: &str| {
        let mut i = vk_hub_proto::Inventory::default();
        i.versions.vk = vk.into();
        i
    };
    for (runs, delivered) in [
        (OLD, true),
        ("0.199.5", true),
        ("0.201.0", false),
        (X, false),
    ] {
        let node = enroll_node(&db, OLD);
        let update = crate::ops::update_operation(&release, false, None);
        let command = db
            .issue_command(&node, update, Duration::from_secs(60), "uid 0", 2)
            .unwrap();
        db.record_node_session(&node, Some(3), "inc", steering, None, 3, || true)
            .unwrap();
        // Nothing before the session said what it runs.
        let (sent, refused) = db.deliverable_commands(&node, Some(3), 4).unwrap();
        assert!(sent.is_empty() && !refused, "{sent:?}");
        db.record_session_inventory(&node, Some(3), inventory(runs), true, 4)
            .unwrap();
        let (sent, refused) = db.deliverable_commands(&node, Some(3), 5).unwrap();
        assert_eq!(
            (sent.len() == 1, refused),
            (delivered, !delivered),
            "{runs}"
        );
        let row = db.node_commands(&node).unwrap().remove(0);
        assert_eq!(row.command.id, command.id);
        assert_eq!(
            matches!(row.outcome, Some(Outcome::Refused { .. })),
            !delivered,
            "{runs}: {row:?}"
        );
    }
}

/// With a recorded issue-time version, relay and registry updates wait for current inventory.
/// The original version or a version below the target permits delivery.
#[test]
fn an_update_is_never_sent_to_a_relay_or_registry_that_moved_on() {
    for (runs, delivered) in [
        (OLD, true),
        ("0.199.5", true),
        ("0.201.0", false),
        (X, false),
    ] {
        let (db, relay) = db_with_relay();
        let update = gitlab::Operation::Update {
            version: X.into(),
            sha256: GITLAB_SHA.into(),
            size: 1,
            signature: None,
        };
        let command = db
            .issue_relay_command(&relay, update, Duration::from_secs(60), "uid 0", 2, |_| {})
            .unwrap();
        let inventory = gitlab::Inventory {
            version: runs.into(),
            hostname: "relay-1".into(),
            system_id: "s_0123456789ab".into(),
            allow: vec![gitlab::ALLOW_UPDATE.into()],
            ..gitlab::Inventory::default()
        };
        db.record_relay(&relay, RelayWrite::Inventory(inventory), 3)
            .unwrap();
        let sent = db
            .take_relay_commands(&relay, std::slice::from_ref(&command.id), 4)
            .unwrap();
        assert_eq!(sent.len() == 1, delivered, "relay on {runs}");
        let row = db.relay_commands(&relay).unwrap().remove(0);
        assert_eq!(
            matches!(row.outcome, Some(Outcome::Refused { .. })),
            !delivered,
            "relay on {runs}: {row:?}"
        );

        let registry = enroll_registry(&db, OLD);
        let update = vk_hub_proto::registry::Operation::Update {
            version: X.into(),
            sha256: REGISTRY_SHA.into(),
            size: 1,
            signature: None,
        };
        let command = db
            .issue_registry_command(&registry, update, Duration::from_secs(60), "uid 0", 2)
            .unwrap();
        let inventory = vk_hub_proto::registry::Inventory {
            hostname: "reg-1".into(),
            version: runs.into(),
            allow: vec![vk_hub_proto::registry::ALLOW_UPDATE.into()],
            ..Default::default()
        };
        db.record_registry(
            &registry,
            crate::store::RegistryWrite::Inventory(inventory),
            3,
        )
        .unwrap();
        let sent = db
            .take_registry_commands(&registry, std::slice::from_ref(&command.id), 4)
            .unwrap();
        assert_eq!(sent.len() == 1, delivered, "registry on {runs}");
        let row = db.registry_commands(&registry).unwrap().remove(0);
        assert_eq!(
            matches!(row.outcome, Some(Outcome::Refused { .. })),
            !delivered,
            "registry on {runs}: {row:?}"
        );
    }
}

/// A relay that took its update and comes back on a relay protocol that can neither be sent it
/// again nor answer it has that update settled as lost: an aborted plan no longer holds for it,
/// heartbeats or not.
#[test]
fn an_update_its_relay_came_back_unable_to_answer_ends_the_hold() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let sent = db
        .take_relay_commands(&relay, std::slice::from_ref(&command), 11)
        .unwrap();
    assert_eq!(sent.len(), 1);
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 12)
        .unwrap();
    db.advance_fleet_update("f1", 13, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
    let old = gitlab::UPDATES - 1;
    db.record_relay_session(&relay, Some(2), "inc", old, 20, || true)
        .unwrap();
    db.record_relay_from_session(
        &relay,
        RelayWrite::Heartbeat(gitlab::Heartbeat::default()),
        21,
        Some(2),
        || true,
    )
    .unwrap();
    db.advance_fleet_update("f1", 22, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_none());
    let row = db.relay_commands(&relay).unwrap().remove(0);
    assert!(
        matches!(row.outcome, Some(Outcome::Failed { .. })),
        "{row:?}"
    );
}

/// An update the hub refused unsent because its peer moved on, which the peer had taken after
/// all, takes the peer's own answer: the hub's refusal was a guess.
#[test]
fn a_peer_s_answer_replaces_the_hub_s_refusal() {
    let (db, relay) = db_with_relay();
    let update = gitlab::Operation::Update {
        version: X.into(),
        sha256: GITLAB_SHA.into(),
        size: 1,
        signature: None,
    };
    let command = db
        .issue_relay_command(&relay, update, Duration::from_secs(60), "uid 0", 2, |_| {})
        .unwrap();
    let inventory = gitlab::Inventory {
        version: X.into(),
        hostname: "relay-1".into(),
        system_id: "s_0123456789ab".into(),
        ..gitlab::Inventory::default()
    };
    db.record_relay(&relay, RelayWrite::Inventory(inventory), 3)
        .unwrap();
    assert!(
        db.take_relay_commands(&relay, std::slice::from_ref(&command.id), 4)
            .unwrap()
            .is_empty()
    );
    let ack = vk_hub_proto::CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Done,
    };
    assert!(db.record_relay_ack(&relay, &ack, 5).unwrap());
    let row = db.relay_commands(&relay).unwrap().remove(0);
    assert_eq!(row.outcome, Some(Outcome::Done));

    let node = enroll_node(&db, OLD);
    let release = db
        .release(VK_SHA)
        .unwrap()
        .map(|row| crate::store::Release {
            sha256: VK_SHA.into(),
            row,
        })
        .unwrap();
    let update = crate::ops::update_operation(&release, false, None);
    let command = db
        .issue_command(&node, update, Duration::from_secs(60), "uid 0", 2)
        .unwrap();
    let mut inventory = vk_hub_proto::Inventory::default();
    inventory.versions.vk = X.into();
    db.record_inventory(&node, inventory, true, 3).unwrap();
    let (sent, refused) = db.deliverable_commands(&node, None, 4).unwrap();
    assert!(sent.is_empty() && refused);
    let ack = vk_hub_proto::CommandAck {
        id: command.id,
        outcome: Outcome::Done,
    };
    assert!(db.record_ack(&node, &ack, 5).unwrap());
    assert_eq!(
        db.node_commands(&node).unwrap()[0].outcome,
        Some(Outcome::Done)
    );
}

/// A relay or registry that took an aborted plan's update, then only reconnects — no
/// heartbeat, inventory, report or answer — holds updates back no longer once silent for
/// [`UPDATE_WAIT`]: a handshake says nothing of its update.
#[test]
fn reconnects_alone_do_not_keep_an_aborted_plan_s_hold() {
    for registry in [false, true] {
        let (db, relay) = db_with_relay();
        let mut row = plan(&[], &[], &[]);
        row.hub.status = MemberStatus::Verified { at: 0 };
        let id = if registry {
            let id = enroll_registry(&db, OLD);
            row.registries = vec![member(&id)];
            row.phase = Phase::Registries;
            id
        } else {
            row.relays = vec![member(&relay)];
            row.phase = Phase::Relays;
            relay
        };
        db.insert_raw_fleet_update("f1", &serde_json::to_vec(&row).unwrap());
        let hub = hub_on(X, None);
        let offline = |_: &str| false;
        db.advance_fleet_update("f1", 10, 0, &hub, &|_: &str| true)
            .unwrap();
        let sent = if registry {
            let command = db.registry_commands(&id).unwrap()[0].command.id.clone();
            db.take_registry_commands(&id, &[command], 11)
                .unwrap()
                .len()
        } else {
            let command = db.relay_commands(&id).unwrap()[0].command.id.clone();
            db.take_relay_commands(&id, &[command], 11).unwrap().len()
        };
        assert_eq!(sent, 1);
        db.steer_fleet_update("f1", Action::Abort, "uid 7", 12)
            .unwrap();
        let mut now = 13;
        for session in 2.. {
            if registry {
                db.record_registry_session(&id, Some(session), "i", 2, now, || true)
                    .unwrap();
            } else {
                db.record_relay_session(&id, Some(session), "i", gitlab::UPDATES, now, || true)
                    .unwrap();
            }
            db.advance_fleet_update("f1", now + 1, 0, &hub, &offline)
                .unwrap();
            if now > 2 + 2 * UPDATE_WAIT.as_secs() {
                break;
            }
            now += 10 * 60;
        }
        assert!(
            db.fleet_update_holding().unwrap().is_none(),
            "registry {registry}"
        );
        assert_eq!(db.updates_under_way(now + 1).unwrap(), Vec::<String>::new());
    }
}

/// An update sent to a relay that keeps reporting yet never answers stays awaited by its
/// aborted plan however long ago it expired: issuing another command to that relay does not
/// prune it, so the hold stays and a late answer is still recorded.
#[test]
fn an_awaited_update_outlives_command_pruning() {
    let (db, relay) = db_with_relay();
    let mut row = plan(&[], &[], &[]);
    row.relays = vec![member(&relay)];
    row.hub.status = MemberStatus::Verified { at: 0 };
    row.phase = Phase::Relays;
    db.create_fleet_update("f1", &row, "uid 0", || Ok(()))
        .unwrap();
    let hub = hub_on(X, None);
    let connected = |_: &str| true;
    db.advance_fleet_update("f1", 10, 0, &hub, &connected)
        .unwrap();
    let command = db.relay_commands(&relay).unwrap()[0].command.id.clone();
    let sent = db
        .take_relay_commands(&relay, std::slice::from_ref(&command), 11)
        .unwrap();
    db.steer_fleet_update("f1", Action::Abort, "uid 7", 12)
        .unwrap();
    let later = sent[0].expires_at + 31 * 86_400;
    db.record_relay(
        &relay,
        RelayWrite::Heartbeat(gitlab::Heartbeat::default()),
        later,
    )
    .unwrap();
    db.advance_fleet_update("f1", later + 1, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
    db.issue_relay_command(
        &relay,
        gitlab::Operation::RemoveRunner {
            name: "r".into(),
            runner_id: 1,
            command: "c".into(),
        },
        Duration::from_secs(60),
        "uid 0",
        later + 2,
        |_| {},
    )
    .unwrap();
    db.advance_fleet_update("f1", later + 3, 0, &hub, &connected)
        .unwrap();
    assert!(db.fleet_update_holding().unwrap().is_some());
    let ack = vk_hub_proto::CommandAck {
        id: command.clone(),
        outcome: Outcome::Done,
    };
    db.record_relay_ack(&relay, &ack, later + 4).unwrap();
    let row = db.relay_commands(&relay).unwrap();
    let row = row.iter().find(|r| r.command.id == command).unwrap();
    assert_eq!(row.outcome, Some(Outcome::Done), "{row:?}");
}
