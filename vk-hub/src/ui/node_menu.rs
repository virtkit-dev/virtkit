//! The menu of nodes beside each pool of the dashboard. The pool takes the colour of its node
//! in the worst condition.

use super::html::Html;
use super::usage::{Range, query};
use crate::fleet_update::HEALTH_WAIT;
use crate::jobs::{Short, nearly_full};
use crate::store::NodeRow;
use std::time::Duration;

/// How long a node has to reconnect after the start of the hub before it shows as unreachable.
/// A node waits at most 75 seconds between two attempts to connect.
const RECONNECT_WAIT: Duration = Duration::from_secs(crate::rollout::GIVE_UP_GRACE_SECS);

/// A node's condition, least severe first, with the short reason its badge shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Standing {
    Fine,
    /// In maintenance or validation, for an update or a reset. If this succeeds, the node goes
    /// back to ready or drained without an operator.
    Updating(&'static str),
    /// The hub started less than [`RECONNECT_WAIT`] ago, and the node has not reconnected since.
    Reconnecting,
    /// Has room for few new jobs, or takes none.
    Full(&'static str),
    /// Unreachable, or quarantined until an operator releases it.
    Down(&'static str),
}

impl Standing {
    /// The standing at `now` (seconds since the epoch) of node `row`, on which the hub has
    /// placed `placed` jobs. The hub started at `hub_started` and has run for `hub_up`.
    ///
    /// An update restarts `vk node run`, which closes the node's session: a disconnected node
    /// that last reported maintenance or validation is unreachable only once the hub has not
    /// heard from it for [`HEALTH_WAIT`]. A restart of the hub closes every session: a node that
    /// the hub last heard from before the restart is unreachable only once [`RECONNECT_WAIT`] has
    /// passed.
    pub(super) fn of(
        row: &NodeRow,
        connected: bool,
        placed: u64,
        hub_started: u64,
        hub_up: Duration,
        now: u64,
    ) -> Standing {
        use vk_hub_proto::NodeState;
        let state = row.report.as_ref().and_then(|r| r.state);
        let restarting = matches!(state, Some(NodeState::Maintenance | NodeState::Validating))
            && (row.last_seen).is_some_and(|at| now.saturating_sub(at) < HEALTH_WAIT.as_secs());
        // `last_seen` can equal `hub_started`: both are whole seconds, and the hub may hear from
        // the node and restart within the same second.
        let reconnecting = !connected
            && hub_up < RECONNECT_WAIT
            && row.last_seen.is_some_and(|at| at <= hub_started);
        if !connected && !restarting && !reconnecting {
            return Standing::Down("unreachable");
        }
        if let Some(state) = state {
            let name = crate::store::state_name(state);
            match state {
                NodeState::Ready => {}
                NodeState::Draining | NodeState::Drained => return Standing::Full(name),
                NodeState::Maintenance | NodeState::Validating => return Standing::Updating(name),
                NodeState::Quarantined => return Standing::Down(name),
            }
        }
        if reconnecting {
            return Standing::Reconnecting;
        }
        match nearly_full(row, placed) {
            Some(Short::Memory) => return Standing::Full("low memory"),
            Some(Short::Cpus) => return Standing::Full("low vCPUs"),
            Some(Short::Disk) => return Standing::Full("low job storage"),
            Some(Short::Jobs) => return Standing::Full("job limit reached"),
            Some(Short::Closed) | None => {}
        }
        let waiting = (row.heartbeat.as_ref())
            .and_then(|h| h.admission.as_ref())
            .is_some_and(|a| a.waiting > 0);
        if waiting {
            return Standing::Full("jobs waiting");
        }
        Standing::Fine
    }

    /// Whether the node's pools take a colour for this standing.
    fn is_trouble(self) -> bool {
        matches!(self, Standing::Full(_) | Standing::Down(_))
    }
}

/// A node in a menu.
pub(super) struct Entry<'a> {
    pub(super) id: &'a str,
    pub(super) hostname: &'a str,
    pub(super) standing: Standing,
}

/// Write `link`, which filters the dashboard by `pool` or shows every node (`None`), then the
/// menu of its `nodes`, sorted by hostname. Each node leads to its *Usage* tab over `range`.
pub(super) fn beside(
    h: &mut Html,
    pool: Option<&str>,
    mut nodes: Vec<Entry<'_>>,
    range: Range,
    link: impl FnOnce(&mut Html),
) {
    nodes.sort_by_key(|n| (n.hostname, n.id));
    let trouble = nodes.iter().filter(|n| n.standing.is_trouble()).count();
    let worst = nodes.iter().map(|n| n.standing).max();
    h.raw(match worst {
        Some(Standing::Down(_)) => "<span class=\"pool bad\">",
        Some(Standing::Full(_)) => "<span class=\"pool warn\">",
        _ => "<span class=\"pool\">",
    });
    link(h);
    if nodes.is_empty() {
        h.raw("</span>");
        return;
    }
    let key = pool.unwrap_or("");
    // After a live update, htmx gives the focus back to the summary by its ID. `checks.js`
    // reopens the menu, then gives the focus back to a node's link by its `href`.
    h.raw("<details class=\"pick\" data-keep=\"nodes/")
        .text(key)
        .raw("\"><summary id=\"nodes/")
        .text(key)
        .raw("\" title=\"");
    let counted = format!("{trouble} of {} nodes unavailable or full", nodes.len());
    h.text(if trouble > 0 {
        &counted
    } else {
        "Select a node"
    })
    .raw("\" aria-label=\"Select a node, ");
    match pool {
        Some(p) => h.raw("pool ").text(p),
        None => h.raw("all nodes"),
    };
    if trouble > 0 {
        h.raw(": ").text(&counted);
    }
    h.raw("\">");
    if trouble > 0 {
        h.text(trouble);
    }
    h.raw("</summary><ul>");
    for n in nodes {
        h.raw("<li><a href=\"/node/")
            .text(n.id)
            .raw("?")
            .text(query(range))
            .raw("\">")
            .node(n.hostname);
        let (badge, why) = match n.standing {
            Standing::Fine => ("", ""),
            Standing::Updating(why) => (" <span class=\"badge busy\">", why),
            Standing::Reconnecting => (" <span class=\"badge busy\">", "reconnecting"),
            Standing::Full(why) => (" <span class=\"badge warn\">", why),
            Standing::Down(why) => (" <span class=\"badge bad\">", why),
        };
        if !badge.is_empty() {
            h.raw(badge).text(why).raw("</span>");
        }
        h.raw("</a></li>");
    }
    h.raw("</ul></details></span>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use vk_hub_proto::{
        Admission, Filesystem, FsUsage, Hardware, Heartbeat, Inventory, NodeState, Report,
        StorageRole,
    };

    /// How long a hub that started long ago has run.
    const LONG: Duration = Duration::from_secs(86_400);

    /// A node with 100 GiB of memory, of which jobs may use 80, 10 vCPUs for jobs and 1000
    /// bytes of job storage, all free.
    fn idle() -> NodeRow {
        NodeRow {
            inventory: Some(Inventory {
                hardware: Hardware {
                    cpus: 5,
                    mem_total_mib: Some(100 << 10),
                    ..Hardware::default()
                },
                storage: vec![Filesystem {
                    role: StorageRole::Jobs,
                    path: "/jobs".into(),
                    device: "8:0".into(),
                    size_bytes: 1000,
                    tmpfs: false,
                    speed: None,
                }],
                ..Inventory::default()
            }),
            heartbeat: Some(Heartbeat {
                mem_available_mib: Some(100 << 10),
                storage: vec![FsUsage {
                    role: StorageRole::Jobs,
                    free_bytes: 1000,
                    free_inodes: 0,
                    inodes: 0,
                }],
                admission: Some(Admission {
                    budget_mib: Some(80 << 10),
                    committed_cpus: Some(0),
                    cpu_budget: Some(10),
                    ..Admission::default()
                }),
                ..Heartbeat::default()
            }),
            ..NodeRow::default()
        }
    }

    fn with(change: impl FnOnce(&mut Heartbeat, &mut Admission)) -> NodeRow {
        let mut row = idle();
        let heartbeat = row.heartbeat.as_mut().unwrap();
        let mut admission = heartbeat.admission.take().unwrap();
        change(heartbeat, &mut admission);
        heartbeat.admission = Some(admission);
        row
    }

    fn in_state(state: NodeState) -> NodeRow {
        NodeRow {
            report: Some(Report {
                state: Some(state),
                ..Report::default()
            }),
            ..idle()
        }
    }

    #[test]
    fn a_node_stands_by_its_connection_its_state_then_the_room_it_has_left() {
        let of = |row: &NodeRow| Standing::of(row, true, 0, 0, LONG, 0);
        assert_eq!(of(&idle()), Standing::Fine);
        // Connected, but it has not reported anything yet.
        assert_eq!(of(&NodeRow::default()), Standing::Fine);
        for (state, standing) in [
            (NodeState::Ready, Standing::Fine),
            (NodeState::Draining, Standing::Full("draining")),
            (NodeState::Drained, Standing::Full("drained")),
            (NodeState::Maintenance, Standing::Updating("maintenance")),
            (NodeState::Validating, Standing::Updating("validating")),
            (NodeState::Quarantined, Standing::Down("quarantined")),
        ] {
            assert_eq!(of(&in_state(state)), standing);
        }

        let memory = Standing::Full("low memory");
        assert_eq!(
            of(&with(|_, a| a.committed_mib = 72 << 10)),
            Standing::Fine,
            "a tenth of the budget left"
        );
        assert_eq!(of(&with(|_, a| a.committed_mib = (72 << 10) + 1)), memory);
        // Other processes of the host use the memory, although no job reserved any.
        assert_eq!(
            of(&with(|h, _| h.mem_available_mib = Some(20 << 10))),
            memory
        );
        assert_eq!(of(&with(|_, a| a.committed_cpus = Some(9))), Standing::Fine);
        assert_eq!(
            of(&with(|_, a| a.committed_cpus = Some(10))),
            Standing::Full("low vCPUs")
        );
        assert_eq!(
            of(&with(|h, _| h.storage[0].free_bytes = 50)),
            Standing::Fine
        );
        assert_eq!(
            of(&with(|h, _| h.storage[0].free_bytes = 49)),
            Standing::Full("low job storage")
        );
        assert_eq!(
            of(&with(|_, a| a.waiting = 1)),
            Standing::Full("jobs waiting")
        );
        let mut capped = idle();
        capped.report = Some(Report {
            concurrency: Some(vk_hub_proto::Concurrency {
                local_ceiling: Some(2),
                ..Default::default()
            }),
            ..Report::default()
        });
        assert_eq!(Standing::of(&capped, true, 1, 0, LONG, 0), Standing::Fine);
        assert_eq!(
            Standing::of(&capped, true, 2, 0, LONG, 0),
            Standing::Full("job limit reached")
        );
    }

    #[test]
    fn a_disconnected_node_is_unreachable_unless_it_is_restarting_for_an_update() {
        let unreachable = Standing::Down("unreachable");
        let seen_at = 1_000_000;
        let after = |row: NodeRow, secs: u64| {
            let row = NodeRow {
                last_seen: Some(seen_at),
                ..row
            };
            Standing::of(&row, false, 0, 0, LONG, seen_at + secs)
        };
        let wait = HEALTH_WAIT.as_secs();
        for (state, name) in [
            (NodeState::Maintenance, "maintenance"),
            (NodeState::Validating, "validating"),
        ] {
            let updating = Standing::Updating(name);
            assert_eq!(after(in_state(state), 0), updating);
            assert_eq!(after(in_state(state), wait - 1), updating);
            assert_eq!(after(in_state(state), wait), unreachable);
            assert_eq!(
                Standing::of(&in_state(state), false, 0, 0, LONG, seen_at),
                unreachable,
                "never seen"
            );
        }
        for state in [
            NodeState::Ready,
            NodeState::Draining,
            NodeState::Drained,
            NodeState::Quarantined,
        ] {
            assert_eq!(after(in_state(state), 0), unreachable);
        }
        assert_eq!(after(NodeRow::default(), 0), unreachable);
    }

    #[test]
    fn a_node_has_time_to_reconnect_after_the_hub_restarts() {
        let unreachable = Standing::Down("unreachable");
        let started = 1_000_000;
        let wait = RECONNECT_WAIT.as_secs();
        let of = |row: NodeRow, seen: Option<u64>, secs: u64| {
            let row = NodeRow {
                last_seen: seen,
                ..row
            };
            Standing::of(
                &row,
                false,
                0,
                started,
                Duration::from_secs(secs),
                started + secs,
            )
        };
        let before = Some(started - 1);
        assert_eq!(of(idle(), before, 0), Standing::Reconnecting);
        assert_eq!(of(idle(), before, wait - 1), Standing::Reconnecting);
        assert_eq!(of(idle(), before, wait), unreachable);
        // The hub heard from the node, then restarted, within the same second.
        assert_eq!(of(idle(), Some(started), 1), Standing::Reconnecting);
        // The node reconnected, then its connection was lost.
        assert_eq!(of(idle(), Some(started + 1), 2), unreachable);
        assert_eq!(of(idle(), None, 1), unreachable, "never seen");
        // The last heartbeat may be out of date: a node that was full may have room now.
        let waiting = with(|_, a| a.waiting = 1);
        assert_eq!(of(waiting, before, 1), Standing::Reconnecting);
        // The state that the node last reported still counts.
        for (state, standing) in [
            (NodeState::Quarantined, Standing::Down("quarantined")),
            (NodeState::Drained, Standing::Full("drained")),
            (NodeState::Maintenance, Standing::Updating("maintenance")),
        ] {
            assert_eq!(of(in_state(state), before, 1), standing);
        }
        let row = NodeRow {
            last_seen: before,
            ..idle()
        };
        assert_eq!(
            Standing::of(&row, true, 0, started, Duration::ZERO, started),
            Standing::Fine
        );
    }

    fn menu(pool: Option<&str>, nodes: &[(&str, &str, Standing)]) -> String {
        let mut h = Html::new();
        let nodes = (nodes.iter())
            .map(|&(id, hostname, standing)| Entry {
                id,
                hostname,
                standing,
            })
            .collect();
        beside(&mut h, pool, nodes, Range::Hour, |h| {
            h.raw("<a>link</a>");
        });
        h.into_string()
    }

    #[test]
    fn a_pool_takes_the_colour_of_its_worst_node_and_counts_those_in_trouble() {
        let full = Standing::Full("low memory");
        let down = Standing::Down("unreachable");
        let updating = Standing::Updating("maintenance");
        for (nodes, class, count) in [
            (vec![Standing::Fine], "pool", None),
            (vec![Standing::Fine, updating], "pool", None),
            (vec![Standing::Fine, Standing::Reconnecting], "pool", None),
            (vec![Standing::Fine, full], "pool warn", Some("1 of 2")),
            (vec![down, updating, full], "pool bad", Some("2 of 3")),
        ] {
            let nodes: Vec<_> = nodes.into_iter().map(|s| ("ab", "n", s)).collect();
            let shown = menu(Some("ci"), &nodes);
            assert!(
                shown.starts_with(&format!("<span class=\"{class}\"><a>link</a>")),
                "{shown}"
            );
            let labels = match count {
                Some(count) => format!(
                    "title=\"{count} nodes unavailable or full\" aria-label=\"Select a node, \
                     pool ci: {count} nodes unavailable or full\">"
                ),
                None => "title=\"Select a node\" aria-label=\"Select a node, pool ci\">".into(),
            };
            assert!(shown.contains(&labels), "{shown}");
        }
        // A pool known only from usage history has no node to list.
        assert_eq!(
            menu(Some("gone"), &[]),
            "<span class=\"pool\"><a>link</a></span>"
        );
    }

    #[test]
    fn a_menu_lists_its_nodes_by_name_with_what_is_wrong() {
        let shown = menu(
            None,
            &[
                ("b1", "z<b>", Standing::Down("unreachable")),
                ("a1", "a", Standing::Fine),
                ("c1", "m", Standing::Reconnecting),
            ],
        );
        assert!(
            shown.ends_with(
                "<ul><li><a href=\"/node/a1?tab=usage\">a</a></li>\
                 <li><a href=\"/node/c1?tab=usage\">m \
                 <span class=\"badge busy\">reconnecting</span></a></li>\
                 <li><a href=\"/node/b1?tab=usage\">z&lt;b&gt; \
                 <span class=\"badge bad\">unreachable</span></a></li></ul></details></span>"
            ),
            "{shown}"
        );
    }
}
