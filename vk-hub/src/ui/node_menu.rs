//! The menu of nodes beside each pool of the dashboard, coloured by the worst of them.

use super::html::Html;
use super::usage::{Range, query};
use crate::jobs::{Short, nearly_full};
use crate::store::NodeRow;

/// Whether a node needs a look, with the reason in a word or two. In order of severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Standing {
    Fine,
    /// Being updated: back by itself.
    Updating(&'static str),
    /// Takes little or no more work.
    Full(&'static str),
    /// Out of reach, or out of service until an operator acts.
    Down(&'static str),
}

impl Standing {
    /// The standing of node `row`, holding `placed` jobs of the hub's.
    pub(super) fn of(row: &NodeRow, connected: bool, placed: u64) -> Standing {
        use vk_hub_proto::NodeState;
        if !connected {
            return Standing::Down("unreachable");
        }
        if let Some(state) = row.report.as_ref().and_then(|r| r.state) {
            let name = crate::store::state_name(state);
            match state {
                NodeState::Ready => {}
                NodeState::Draining | NodeState::Drained => return Standing::Full(name),
                NodeState::Maintenance | NodeState::Validating => return Standing::Updating(name),
                NodeState::Quarantined => return Standing::Down(name),
            }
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

    /// Whether it colours the node's pools.
    fn is_trouble(self) -> bool {
        matches!(self, Standing::Full(_) | Standing::Down(_))
    }
}

/// A node as the menus list it.
pub(super) struct Entry<'a> {
    pub(super) id: &'a str,
    pub(super) hostname: &'a str,
    pub(super) standing: Standing,
}

/// `link`, the filter of `pool` or of every node (`None`), beside a menu of its `nodes` by
/// name, each leading to its *Usage* tab over `range`.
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
    // The IDs let a live update give the focus back.
    h.raw("<details class=\"pick\" data-keep=\"nodes/")
        .text(key)
        .raw("\"><summary id=\"nodes/")
        .text(key)
        .raw("\" title=\"");
    let title = match trouble {
        0 => "Select a node".to_string(),
        n => format!("{n} of {} nodes down, drained or full", nodes.len()),
    };
    h.text(&title).raw("\" aria-label=\"").text(&title);
    match pool {
        Some(p) => h.raw(", pool ").text(p),
        None => h.raw(", all nodes"),
    };
    h.raw("\">");
    if trouble > 0 {
        h.text(trouble);
    }
    h.raw("</summary><ul>");
    for n in nodes {
        h.raw("<li><a id=\"nodes/")
            .text(key)
            .raw("/")
            .text(n.id)
            .raw("\" href=\"/node/")
            .text(n.id)
            .raw("?")
            .text(query(range))
            .raw("\">")
            .node(n.hostname);
        let (badge, why) = match n.standing {
            Standing::Fine => ("", ""),
            Standing::Updating(why) => (" <span class=\"badge busy\">", why),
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

    /// A node of 100 GiB, 10 vCPUs of budget and 1000 bytes of job storage, all free.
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
    fn a_node_stands_by_its_reach_its_state_then_the_room_it_has_left() {
        let of = |row: &NodeRow| Standing::of(row, true, 0);
        assert_eq!(of(&idle()), Standing::Fine);
        // It has said nothing yet.
        assert_eq!(of(&NodeRow::default()), Standing::Fine);
        assert_eq!(
            Standing::of(&in_state(NodeState::Drained), false, 0),
            Standing::Down("unreachable")
        );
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
        // The host's other processes hold it, whatever the jobs reserved.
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
        assert_eq!(Standing::of(&capped, true, 1), Standing::Fine);
        assert_eq!(
            Standing::of(&capped, true, 2),
            Standing::Full("job limit reached")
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
            (vec![Standing::Fine, full], "pool warn", Some("1 of 2")),
            (vec![down, updating, full], "pool bad", Some("2 of 3")),
        ] {
            let nodes: Vec<_> = nodes.into_iter().map(|s| ("ab", "n", s)).collect();
            let shown = menu(Some("ci"), &nodes);
            assert!(
                shown.starts_with(&format!("<span class=\"{class}\"><a>link</a>")),
                "{shown}"
            );
            match count {
                Some(count) => assert!(shown.contains(&format!("title=\"{count} nodes "))),
                None => assert!(shown.contains("title=\"Select a node\"")),
            }
        }
        // A pool only the history knows has no node to select.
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
            ],
        );
        assert!(
            shown.ends_with(
                "<ul><li><a id=\"nodes//a1\" href=\"/node/a1?tab=usage\">a</a></li>\
                 <li><a id=\"nodes//b1\" href=\"/node/b1?tab=usage\">z&lt;b&gt; \
                 <span class=\"badge bad\">unreachable</span></a></li></ul></details></span>"
            ),
            "{shown}"
        );
    }
}
