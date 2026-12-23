//! The fleet site for `vk-hub serve`: the nodes table, per-node inventory, load, workloads,
//! steering, commands, releases and rollouts, and the audit log. Operators steer nodes and
//! pause, resume or abort rollouts through the shared admin-socket operations ([`crate::ops`])
//! as their session's principal; a node's page offers, in plain words, only those that apply
//! to where the node stands ([`Panel`]). A reset, which deletes what the node's past jobs
//! left, is confirmed first ([`actions::ask_first`]). Monitoring-only nodes have no steering
//! controls.
//! Operators add releases and start rollouts from `/updates` ([`super::operations`]); the
//! jobs placed through the client API are listed, read only, on `/jobs`, a failed one with a
//! page of its own ([`super::jobs`]); the API keys and the client instances using them on
//! `/keys`, where operators also create and revoke keys ([`super::clients`]).
//! Operators issue enrollment tokens from the nodes page ([`create_token`]), and grant OIDC
//! sign-in roles from `/users` ([`super::users`]), which only their navigation links to.

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Result;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use vk_hub_proto::{
    Acquisition, Operation, Outcome, RunnerMode, RunnerState, SpeedClass, StorageRole, WorkloadKind,
};

use super::html::Html;
use super::pages::{
    self, bytes, column_is, count, dash, end_section, header_cells, kv, kv_html, kv_node, mib,
    open_cell, rough_bytes, rough_count, section, started,
};
use super::sse::{self, Source};
use super::{Auth, Body, Ui, actions, blocking, field, job_output, message, operations, page};
use crate::ops::{self, NodeView};
use crate::rollout::{DeleteRule, NodeStatus, Rollout, RolloutAction, RolloutState};
use crate::server::{HEARTBEAT, Hub};
use crate::store::{
    CommandRow, MonitoringOnly, NodeRow, NotEnrolled, PoolsRefused, Release, Role, RolloutConflict,
    RolloutUndeletable,
};

/// A node page's latest commands.
const NODE_COMMANDS: usize = 20;

/// Where the nodes page's form issues an enrollment token.
pub(super) const TOKEN_PATH: &str = "/tokens";

/// Fleet → *Compute*: the nodes table. `/` redirects to the Dashboard.
pub(super) const NODES_PATH: &str = "/nodes";

/// Token lifetimes offered by the form, in seconds. The first is the default, matching
/// `vk-hub token create`; the CLI accepts any lifetime up to the store's limit.
const TOKEN_TTLS: [(u64, &str); 4] = [
    (3_600, "1 hour"),
    (600, "10 minutes"),
    (86_400, "1 day"),
    (7 * 86_400, "7 days"),
];

/// What the fleet's pages keep: the nodes table, and `/updates`' and `/updates/rollouts`' parts
/// once for every viewer's page and once for every operator's, each rendered once for every
/// page showing it ([`sse::feed`]). `/updates` shows releases, what runs them and their
/// updates and, for an operator, the forms that start them; both follow [`Hub::touch`] alone —
/// which also notes a node enrolled, renamed or removed, and a registry or relay connecting,
/// reporting or answering an update — not every node's, registry's or relay's heartbeat.
pub(super) struct FleetSite {
    /// Pending confirmations, shared with the hub's update, which hands them over.
    pub(super) questions: Arc<actions::Questions>,
    /// Whether a release or CI tools are being uploaded.
    pub(super) uploading: operations::Uploading,
    nodes_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    updates_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    steered_updates_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    rollouts_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    steered_rollouts_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    /// `/jobs`' newest pages, by filter.
    jobs: Arc<super::jobs::Renders>,
    /// What `/egress`' pages and streams share.
    egress: Arc<super::egress::Caches>,
    /// `/gitlab`' and `/keys`' fragments, once for every viewer's page and once for every
    /// operator's.
    clients_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
    steered_clients_feed: tokio::sync::watch::Sender<Option<bytes::Bytes>>,
}

impl FleetSite {
    pub(super) fn new(hub: &Arc<Hub>) -> Self {
        FleetSite {
            questions: (hub.self_update.get())
                .map_or_else(Default::default, |u| u.questions.clone()),
            uploading: operations::Uploading::new(),
            nodes_feed: sse::feed(hub.subscribe(), counted_events(hub, nodes_events(hub))),
            updates_feed: sse::feed(
                hub.subscribe_touched(),
                counted_events(hub, updates_events(hub, false)),
            ),
            steered_updates_feed: sse::feed(
                hub.subscribe_touched(),
                counted_events(hub, updates_events(hub, true)),
            ),
            rollouts_feed: sse::feed(
                hub.subscribe_touched(),
                counted_events(hub, rollouts_events(hub, false)),
            ),
            steered_rollouts_feed: sse::feed(
                hub.subscribe_touched(),
                counted_events(hub, rollouts_events(hub, true)),
            ),
            jobs: Arc::default(),
            egress: Arc::default(),
            clients_feed: sse::feed(hub.subscribe_clients(), clients_events(hub, false)),
            steered_clients_feed: sse::feed(hub.subscribe_clients(), clients_events(hub, true)),
        }
    }
}

/// The event `/events/<event>` swaps its fragment in on, if it is one of the fleet's.
pub(super) fn event_name(event: &str) -> Option<&'static str> {
    match event {
        "nodes" => Some("nodes"),
        UPDATES_EVENT => Some(UPDATES_EVENT),
        ROLLOUTS_EVENT => Some(ROLLOUTS_EVENT),
        OLD_UPDATES_EVENT => Some(OLD_UPDATES_EVENT),
        super::jobs::EVENT => Some(super::jobs::EVENT),
        super::clients::EVENT => Some(super::clients::EVENT),
        super::clients::GITLAB_EVENT => Some(super::clients::GITLAB_EVENT),
        _ if super::clients::server_event(event).is_some() => Some(super::clients::SERVER_EVENT),
        super::egress::EVENT => Some(super::egress::EVENT),
        super::lanes::EVENT => Some(super::lanes::EVENT),
        super::utilization::EVENT => Some(super::utilization::EVENT),
        super::storage::EVENT => Some(super::storage::EVENT),
        super::media::EVENT => Some(super::media::EVENT),
        super::hub::EVENT => Some(super::hub::EVENT),
        super::hub_health::EVENT => Some(super::hub_health::EVENT),
        super::relay_load::EVENT => Some(super::relay_load::EVENT),
        _ if job_event(event).is_some() => Some(job_output::RECORD),
        _ if super::registries::event_id(event).is_some() => Some(super::registries::EVENT),
        _ if super::relays::event_id(event).is_some() => Some(super::relays::EVENT),
        _ => event
            .strip_prefix("node/")
            .filter(|id| vk_hub_proto::valid_id(id))
            .map(|_| "node"),
    }
}

/// The job `/events/<event>` follows, `job/<id>`, if it is one.
fn job_event(event: &str) -> Option<&str> {
    let events = job_output::EVENTS.strip_prefix("/events/")?;
    event
        .strip_prefix(events)
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// A fleet `/events/<event>[?<query>]` stream for `auth`'s page. Operators see rollout buttons
/// on `/updates` and node steering actions rendered per stream with the session's CSRF
/// token. `/jobs`' and `/egress`' streams follow the filter in `query`; a job's page's,
/// `job/<id>`, its output.
pub(super) fn source(
    event: &str,
    query: Option<&str>,
    hub: &Arc<Hub>,
    site: &FleetSite,
    auth: &Auth,
) -> Option<Source> {
    let steer = auth.session.role >= Role::Operator;
    match event {
        super::jobs::EVENT => {
            let filter = super::jobs::stream_filter(query)?;
            return Some(own_counted(
                hub,
                super::jobs::source(hub, &site.jobs, filter),
            ));
        }
        // A job's page takes no query.
        _ if job_event(event).is_some() => {
            return job_event(event)
                .filter(|_| query.is_none())
                .map(|id| job_output::source(hub, id, counts_oob(hub), steer));
        }
        super::egress::EVENT => {
            return Some(own_counted(
                hub,
                super::egress::source(hub, &site.egress, query, steer),
            ));
        }
        // The keys' or GitLab's page's: one rendering of both, each page told of its session's
        // end in its own.
        super::clients::EVENT | super::clients::GITLAB_EVENT => {
            let feed = if steer {
                &site.steered_clients_feed
            } else {
                &site.clients_feed
            };
            return Some(Source::Shared {
                name: match event {
                    super::clients::EVENT => super::clients::EVENT,
                    _ => super::clients::GITLAB_EVENT,
                },
                feed: feed.subscribe(),
                events: clients_events(hub, steer),
            });
        }
        super::lanes::EVENT => {
            return Some(Source::Own {
                name: super::lanes::EVENT,
                changes: hub.subscribe_server(),
                render: counted(hub, super::lanes::live_render(hub)),
            });
        }
        super::utilization::EVENT => {
            let query = super::utilization::Query::of(query)?;
            return Some(Source::Own {
                name: super::utilization::EVENT,
                changes: hub.subscribe(),
                render: counted(
                    hub,
                    super::utilization::live_render(
                        hub,
                        query,
                        steer_token(auth).map(str::to_string),
                    ),
                ),
            });
        }
        super::hub::EVENT => {
            let range = super::usage::of_query(query?)?;
            return Some(Source::Own {
                name: super::hub::EVENT,
                changes: hub.own.subscribe(),
                render: counted(hub, super::hub::live_render(hub, range)),
            });
        }
        super::hub_health::EVENT => {
            let range = super::hub_health::stream_range(query)?;
            return Some(Source::Own {
                name: super::hub_health::EVENT,
                changes: hub.own.subscribe(),
                render: counted(hub, super::hub_health::live_render(hub, range)),
            });
        }
        super::relay_load::EVENT => {
            let range = super::relay_load::stream_range(query)?;
            return Some(Source::Own {
                name: super::relay_load::EVENT,
                changes: hub.subscribe(),
                render: counted(hub, super::relay_load::live_render(hub, range)),
            });
        }
        super::storage::EVENT => {
            let range = super::storage::stream_range(query)?;
            return Some(Source::Own {
                name: super::storage::EVENT,
                changes: hub.subscribe(),
                render: counted(hub, super::storage::live_render(hub, range)),
            });
        }
        super::media::EVENT => {
            return Some(Source::Own {
                name: super::media::EVENT,
                changes: hub.media_catalog.subscribe(),
                render: counted(hub, super::media::live_render(hub, steer)),
            });
        }
        "nodes" => {
            return Some(Source::Shared {
                name: "nodes",
                feed: site.nodes_feed.subscribe(),
                events: counted_events(hub, nodes_events(hub)),
            });
        }
        UPDATES_EVENT => {
            let feed = if steer {
                &site.steered_updates_feed
            } else {
                &site.updates_feed
            };
            return Some(Source::Shared {
                name: LIVE_END_EVENT,
                feed: feed.subscribe(),
                events: counted_events(hub, updates_events(hub, steer)),
            });
        }
        OLD_UPDATES_EVENT => {
            let render: sse::Render = Arc::new(|| {
                Ok(format!(
                    "<p class=\"empty\">The hub was updated since this page was loaded: \
                     <a href=\"{UPDATES_PATH}\">reload it</a>.</p>"
                ))
            });
            return Some(Source::Own {
                name: OLD_UPDATES_EVENT,
                changes: hub.subscribe_touched(),
                render,
            });
        }
        ROLLOUTS_EVENT => {
            let feed = if steer {
                &site.steered_rollouts_feed
            } else {
                &site.rollouts_feed
            };
            return Some(Source::Shared {
                name: LIVE_END_EVENT,
                feed: feed.subscribe(),
                events: counted_events(hub, rollouts_events(hub, steer)),
            });
        }
        _ => {}
    }
    if let Some(name) = super::clients::server_event(event) {
        return Some(Source::Own {
            name: super::clients::SERVER_EVENT,
            changes: hub.subscribe_server(),
            render: counted(hub, super::clients::server_render(hub, name, steer)),
        });
    }
    if let Some(id) = super::registries::event_id(event) {
        // A registry's page follows its *Usage* tab alone.
        let range = super::usage::of_query(query?)?;
        // Its heartbeats wake the stream as a node's do.
        let changes = hub.subscribe_node(id);
        let (h, id) = (hub.clone(), id.to_string());
        let render: sse::Render = Arc::new(move || super::registries::render_usage(&h, &id, range));
        return Some(Source::Own {
            name: super::registries::EVENT,
            changes,
            render: counted(hub, render),
        });
    }
    if let Some(id) = super::relays::event_id(event) {
        let range = super::usage::of_query(query?)?;
        // Relay heartbeats wake the same per-ID stream as node heartbeats.
        let changes = hub.subscribe_node(id);
        let (h, id) = (hub.clone(), id.to_string());
        let render: sse::Render = Arc::new(move || super::relays::render_usage(&h, &id, range));
        return Some(Source::Own {
            name: super::relays::EVENT,
            changes,
            render: counted(hub, render),
        });
    }
    let id = event
        .strip_prefix("node/")
        .filter(|id| vk_hub_proto::valid_id(id))?
        .to_string();
    let tab = match query {
        None => None,
        Some(q) => Some(super::usage::of_query(q)?),
    };
    let render: sse::Render = {
        let (hub, id) = (hub.clone(), id.clone());
        let csrf = steer_token(auth).map(str::to_string);
        Arc::new(move || match tab {
            None => render_node(&hub, &id, csrf.as_deref()),
            Some(range) => render_usage(&hub, &id, range),
        })
    };
    Some(Source::Own {
        name: "node",
        changes: crate::jobs::subscribe_node_work(hub, &id),
        render: counted(hub, render),
    })
}

/// `source`, a page's own fragment, followed by the navigation's counts ([`counted`]).
fn own_counted(hub: &Arc<Hub>, source: Source) -> Source {
    match source {
        Source::Own {
            name,
            changes,
            render,
        } => Source::Own {
            name,
            changes,
            render: counted(hub, render),
        },
        other => other,
    }
}

/// The page for `path`, if it is one of the fleet's: read-only, for any session. `swap` as
/// for [`super::jobs::get`].
pub(super) async fn get(
    path: &str,
    query: Option<&str>,
    auth: &Auth,
    ui: &Ui,
    site: &FleetSite,
    swap: bool,
) -> Result<Option<Response<Body>>> {
    let hub = ui.hub.clone();
    let now = crate::now_secs();
    if path == "/" {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static(super::utilization::PATH),
        );
        return Ok(Some(resp));
    }
    if path == NODES_PATH {
        let views = blocking(move || crate::ops::node_views(&hub)).await?;
        return Ok(Some(page(nodes(auth, &views, now))));
    }
    if let Some(sha256) = super::tools::download_target(path) {
        return Ok(Some(super::tools::download(auth, ui, sha256).await?));
    }
    if let Some(sha256) = super::tools::detail_target(path) {
        return Ok(Some(super::tools::detail(auth, ui, sha256).await?));
    }
    if path == super::media::PATH {
        return Ok(Some(super::media::list(auth, ui).await?));
    }
    if let Some(sha256) = super::media::detail_target(path) {
        return Ok(Some(super::media::detail(auth, ui, sha256).await?));
    }
    if path == UPDATES_PATH {
        let steer = auth.session.role >= Role::Operator;
        let parts = blocking(move || read_updates(&hub, steer, now)).await?;
        return Ok(Some(page(updates_page(auth, &parts))));
    }
    if path == ROLLOUTS_PATH {
        let steer = auth.session.role >= Role::Operator;
        let part = blocking(move || rollouts_part(&hub, steer, now)).await?;
        return Ok(Some(page(rollouts_page(auth, &part))));
    }
    if path == ALL_RELEASES_PATH {
        let releases = blocking(move || hub.db.releases()).await?;
        let mut main = Html::new();
        main.raw("<h1>Releases</h1><p><a href=\"/updates\">Back to updates</a></p><section>");
        releases_table(&mut main, &releases);
        main.raw("</section>");
        return Ok(Some(page(layout("Releases", UPDATES_PATH, auth, &main))));
    }
    if path == "/audit" {
        let (filter, before) = pages::audit_query(query);
        let (audit, subjects) = blocking(move || {
            let found = hub.db.audit_search(&filter, before, pages::AUDIT_PAGE)?;
            let actors = hub.db.audit_actors()?;
            let nodes = hub
                .db
                .node_names()?
                .into_iter()
                .map(|(id, name)| pages::Subject {
                    id,
                    name,
                    page: "/node/",
                });
            let registries = hub
                .db
                .registries()?
                .into_iter()
                .map(|(id, row)| pages::Subject {
                    id,
                    name: row.hostname,
                    page: super::registries::DETAIL_PREFIX,
                });
            let subjects: Vec<pages::Subject> = nodes.chain(registries).collect();
            let page = pages::AuditPage {
                filter,
                found,
                actors,
                before,
            };
            anyhow::Ok((page, subjects))
        })
        .await?;
        return Ok(Some(page(pages::audit(
            auth,
            &audit,
            Some(&subjects),
            &nav(auth.session.role >= Role::Operator, &auth.gitlabs),
        ))));
    }
    if path == super::users::PATH {
        return super::users::get(auth, ui).await.map(Some);
    }
    if path == super::settings::PATH {
        return super::settings::get(auth, ui).await.map(Some);
    }
    if path == super::hub::PATH {
        return super::hub::get(query, auth, ui).await.map(Some);
    }
    if path == super::registries::PATH {
        if let Some(to) = super::storage::moved(query) {
            return Ok(Some(moved_permanently(&to)));
        }
        return super::registries::list(auth, ui).await.map(Some);
    }
    if path == super::subjects::PATH {
        return super::subjects::get(query, auth, ui).await.map(Some);
    }
    if let Some(id) = super::registries::detail_target(path) {
        return super::registries::detail(id, query, auth, ui)
            .await
            .map(Some);
    }
    if let Some(to) = moved(path, query) {
        return Ok(Some(moved_permanently(&to)));
    }
    let clients = match path {
        super::clients::KEYS_PATH => Some(super::clients::Page::Keys),
        super::clients::GITLAB_PATH => Some(super::clients::Page::Servers),
        _ => super::clients::server_target(path).map(super::clients::Page::Server),
    };
    if let Some(at) = clients {
        return super::clients::get(at, auth, ui).await.map(Some);
    }
    if path == super::lanes::PATH {
        return super::lanes::get(query, auth, ui).await.map(Some);
    }
    if path == super::utilization::GRAFANA_PATH {
        return Ok(Some(super::utilization::grafana()));
    }
    if path == super::utilization::PATH {
        return match super::utilization::Board::of(query) {
            Some(super::utilization::Board::Compute) => {
                super::utilization::get(query, auth, &ui.hub).await
            }
            Some(super::utilization::Board::Storage) => super::storage::get(query, auth, ui).await,
            Some(super::utilization::Board::Relays) => {
                super::relay_load::get(query, auth, ui).await
            }
            Some(super::utilization::Board::Hub) => super::hub_health::get(query, auth, ui).await,
            None => Ok(super::message(StatusCode::NOT_FOUND, "No such view.")),
        }
        .map(Some);
    }
    if let Some(id) = super::relays::add_runner_target(path) {
        return super::relays::add_runner_page(id, auth, ui).await.map(Some);
    }
    if let Some(id) = super::relays::detail_target(path) {
        return super::relays::detail(id, query, auth, ui).await.map(Some);
    }
    if let Some((gitlab, id)) = super::projects::target(path) {
        return super::projects::get(gitlab, id, auth, ui).await.map(Some);
    }
    if path == super::egress::PATH {
        return super::egress::get(query, auth, &site.egress, ui)
            .await
            .map(Some);
    }
    if let Some(id) = super::egress::row_target(path) {
        return super::egress::row(id, query, auth, ui).await.map(Some);
    }
    if path == super::jobs::PATH {
        return super::jobs::get(query, auth, &site.jobs, ui, swap)
            .await
            .map(Some);
    }
    if let Some(id) = path.strip_prefix(super::jobs::DETAIL_PREFIX)
        && vk_hub_proto::valid_id(id)
    {
        return super::jobs::detail(id, auth, ui).await.map(Some);
    }
    if let Some(id) = path.strip_prefix("/node/")
        && vk_hub_proto::valid_id(id)
    {
        let id = id.to_string();
        if NodeTab::of(query) == NodeTab::Usage {
            let form = super::decode_form(query.unwrap_or("").as_bytes());
            let range =
                super::usage::Range::of(field(&form, "range")).unwrap_or(super::usage::Range::Hour);
            let read = blocking(move || {
                let Some(row) = hub.db.node(&id)? else {
                    return anyhow::Ok(None);
                };
                let view = super::usage::View::read(&hub, &crate::usage::Source::node(&id), range)?;
                anyhow::Ok(Some((view, id, row)))
            })
            .await?;
            return Ok(Some(match read {
                Some((view, id, row)) => page(node_usage(auth, &id, &row, &view)),
                None => message(StatusCode::NOT_FOUND, "There is no such node."),
            }));
        }
        let detail = blocking(move || read_node(&hub, &id)).await?;
        return Ok(Some(match detail {
            Some(detail) => page(node(auth, &detail, now)),
            None => message(StatusCode::NOT_FOUND, "There is no such node."),
        }));
    }
    Ok(None)
}

/// The redirect destination for an old page address, if any.
pub(super) fn moved(path: &str, query: Option<&str>) -> Option<String> {
    if path == super::clients::PATH {
        return Some(super::clients::moved(query).to_string());
    }
    if path == super::clients::RELAYS_PATH {
        return Some(format!(
            "{}#{}",
            super::clients::GITLAB_PATH,
            super::clients::ADAPTERS_ID
        ));
    }
    // Old links to the Updates page and its full release list.
    if let Some(rest) = path.strip_prefix("/operations")
        && (rest.is_empty() || rest == "/releases")
    {
        return Some(format!("{UPDATES_PATH}{rest}"));
    }
    super::lanes::moved(path)
        .or_else(|| super::projects::moved(path))
        .or_else(|| super::utilization::moved(path, query))
}

/// A permanent redirect to `to`, a path built from checked names.
fn moved_permanently(to: &str) -> Response<Body> {
    let mut resp = Response::new(Body::default());
    *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(to).unwrap_or(HeaderValue::from_static("/")),
    );
    resp
}

/// The nodes table, as one rendering for every nodes page.
fn nodes_events(hub: &Arc<Hub>) -> sse::Events {
    let hub = hub.clone();
    let render: sse::Render = Arc::new(move || {
        let nodes = crate::ops::node_views(&hub)?;
        Ok(nodes_table(&nodes, crate::now_secs()).into_string())
    });
    sse::Events::from([("nodes", render)])
}

/// `/updates`' parts, as one rendering for every page showing them: with the update forms
/// and rollouts' buttons for an operator's, without for a viewer's. An operator's has the form
/// that starts a rollout too ([`operations::start_rollout`]). A rendering calls the parts in
/// order: the first reads what they share ([`Held`]), the others reuse it.
fn updates_events(hub: &Arc<Hub>, steer: bool) -> sse::Events {
    let held: Arc<Mutex<Option<Held>>> = Arc::default();
    let first: sse::Render = {
        let (hub, held) = (hub.clone(), held.clone());
        Arc::new(move || {
            let read = Held::read(&hub)?;
            let part = releases_part(&hub, &read.releases);
            *held.lock().unwrap_or_else(PoisonError::into_inner) = Some(read);
            Ok(part.into_string())
        })
    };
    let part = |f: fn(&Hub, &Held, bool, u64) -> Result<Html>| -> sse::Render {
        let (hub, held) = (hub.clone(), held.clone());
        Arc::new(move || {
            let kept = held.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let read = match kept {
                Some(read) => read,
                None => Held::read(&hub)?,
            };
            Ok(f(&hub, &read, steer, crate::now_secs())?.into_string())
        })
    };
    let mut events: Vec<(&'static str, sse::Render)> = vec![
        (UPDATES_EVENT, first),
        (
            FLEET_EVENT,
            part(|hub, _, steer, now| fleet_part(hub, steer, now)),
        ),
        (PEERS_EVENT, part(peers_part)),
        (NODES_EVENT, part(nodes_part)),
        (TOOLS_EVENT, part(|hub, _, steer, _| tools_part(hub, steer))),
    ];
    if steer {
        events.push((
            operations::START_ROLLOUT,
            part(|_, held, _, _| {
                let mut h = Html::new();
                operations::start_rollout(&mut h, &held.releases, &held.views, None);
                Ok(h)
            }),
        ));
    }
    events.into()
}

/// What `/updates`' parts share: the releases held and the nodes.
#[derive(Clone)]
struct Held {
    releases: Arc<[Release]>,
    views: Arc<[NodeView]>,
}

impl Held {
    fn read(hub: &Hub) -> Result<Held> {
        Ok(Held {
            releases: hub.db.releases()?.into(),
            views: crate::ops::node_views(hub)?.into(),
        })
    }
}

/// `/updates/rollouts`' list, one rendering for every page showing it, with the rollouts'
/// buttons for an operator's.
fn rollouts_events(hub: &Arc<Hub>, steer: bool) -> sse::Events {
    let hub = hub.clone();
    let render: sse::Render =
        Arc::new(move || Ok(rollouts_part(&hub, steer, crate::now_secs())?.into_string()));
    sse::Events::from([(ROLLOUTS_EVENT, render)])
}

/// Node `id`'s page fragment, with its steering actions given `csrf`, or the line saying it
/// has gone.
fn render_node(hub: &Hub, id: &str, csrf: Option<&str>) -> Result<String> {
    Ok(match read_node(hub, id)? {
        Some(detail) => node_detail(&detail, crate::now_secs(), csrf).into_string(),
        None => gone().into_string(),
    })
}

/// Node `id`'s *Usage* tab fragment over `range`, or the line saying it has gone.
fn render_usage(hub: &Hub, id: &str, range: super::usage::Range) -> Result<String> {
    Ok(match hub.db.node(id)? {
        Some(row) => {
            let view = super::usage::View::read(hub, &crate::usage::Source::node(id), range)?;
            usage_detail(&row, &view).into_string()
        }
        None => gone().into_string(),
    })
}

/// What the node page shows of node `id`, or `None` for no such node.
fn read_node(hub: &Hub, id: &str) -> Result<Option<NodeDetail>> {
    let Some((row, workloads)) = hub.db.node_with_workloads(id)? else {
        return Ok(None);
    };
    let mut commands = hub.db.node_commands(id)?;
    commands.reverse();
    commands.truncate(NODE_COMMANDS);
    let view = crate::ops::node_view(hub, id.to_string(), &row, hub.db.target()?.as_ref());
    let tools = super::tools::read_node(hub, id, &row, view.connected, view.tools_peers.clone())?;
    Ok(Some(NodeDetail {
        view,
        workloads,
        commands,
        tools,
        row,
    }))
}

/// What a node's page shows.
struct NodeDetail {
    view: NodeView,
    row: NodeRow,
    /// `None` until the node has listed any.
    workloads: Option<crate::store::Workloads>,
    /// The latest, newest first.
    commands: Vec<CommandRow>,
    tools: super::tools::NodeTools,
}

/// `/node/<id>/action`'s node, if `path` is that for a well-formed ID.
pub(super) fn action_node(path: &str) -> Option<&str> {
    path.strip_prefix("/node/")?
        .strip_suffix("/action")
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// What an operator asks of a node.
enum Steer {
    Ceiling(Option<u32>),
    Acquisition(Acquisition),
    Command(Operation),
    /// The pools to put the node in, replacing those it is in.
    Pools(Vec<String>),
    /// Build the CI tools of this sha256, those the settings keep the node on, now.
    Tools(String),
}

/// Marks why a build of CI tools asked from a node's page was not issued.
#[derive(Debug)]
struct ToolsRefused;

impl std::fmt::Display for ToolsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the CI tools build was refused")
    }
}

/// What `form` asks, or why it is no action.
fn steer(form: &[(String, String)]) -> Result<Steer, &'static str> {
    Ok(match field(form, "op").unwrap_or("") {
        "ceiling" => match field(form, "ceiling").map(|c| c.trim().parse::<u32>()) {
            Some(Ok(n)) if n > 0 => Steer::Ceiling(Some(n)),
            _ => {
                return Err(
                    "Refused: a ceiling is a number of jobs, at least 1. To take no jobs, \
                     stop acquisition.",
                );
            }
        },
        "lift-ceiling" => Steer::Ceiling(None),
        "pools" => {
            let mut pools: Vec<_> = field(form, "pools")
                .unwrap_or("")
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect();
            // Match the store's order and deduplication so the reply agrees with the page.
            // Validation stays in the store.
            pools.sort();
            pools.dedup();
            Steer::Pools(pools)
        }
        "tools" => match field(form, "tools").filter(|t| vk_hub_proto::valid_sha256(t)) {
            Some(sha256) => Steer::Tools(sha256.to_string()),
            None => return Err("Refused: name the CI tools by their sha256."),
        },
        "stop" => Steer::Acquisition(Acquisition::Stop),
        "resume" => Steer::Acquisition(Acquisition::Run),
        "drain" => Steer::Command(Operation::Drain),
        "undrain" => Steer::Command(Operation::Undrain),
        "quarantine" => Steer::Command(Operation::Quarantine),
        "release" => Steer::Command(Operation::Release),
        "reset" => Steer::Command(Operation::Reset {
            images: field(form, "keep_images") != Some("yes"),
        }),
        _ => return Err("No such action."),
    })
}

/// `POST /node/<id>/action`: run the shared admin-socket operation as the operator's session
/// principal. For htmx, return a status line while the node's fragment updates live.
/// For plain forms, redirect to the node's page or show the refusal. A removal goes to the
/// nodes list instead.
pub(super) async fn node_action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &FleetSite,
    id: &str,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(actions::refused(htmx, status, text)),
    };
    if field(&form, "op") == Some(REMOVE.op) {
        return remove_node(ui, site, htmx, &auth, &form, id).await;
    }
    let steer = match steer(&form) {
        Ok(steer) => steer,
        Err(why) => return Ok(actions::refused(htmx, StatusCode::BAD_REQUEST, why)),
    };
    if let Steer::Command(Operation::Reset { images }) = steer {
        // Asked only of a node it can be issued to.
        let hub = ui.hub.clone();
        let node = id.to_string();
        let row = blocking(move || hub.db.node(&node)).await?;
        let Some(row) = row else {
            return Ok(actions::refused(
                htmx,
                StatusCode::NOT_FOUND,
                "There is no such node.",
            ));
        };
        if let Err(e) = crate::store::steerable(id, &row) {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e:#}."),
            ));
        }
        let back = format!("/node/{id}");
        let ask = actions::Ask {
            path: format!("{back}/action"),
            back,
            op: "reset".into(),
            what: if images {
                "Reset this node? The node drains and stops processes left by its past jobs. \
                 It deletes their job directories and its idle host checkouts. It also evicts \
                 its idle cached images, which later jobs pull or build again."
                    .into()
            } else {
                "Reset this node? The node drains and stops processes left by its past jobs. \
                 It deletes their job directories and its idle host checkouts. It keeps its \
                 cached images."
                    .into()
            },
            detail: Html::new(),
            asked: vec![("keep_images", if images { "no" } else { "yes" }.into())],
        };
        if let Some(asked) = actions::ask_first(&site.questions, layout, htmx, &auth, &form, &ask)?
        {
            return Ok(asked);
        }
    }
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let node = id.to_string();
    let done = blocking(move || {
        let desired = |d: Option<vk_hub_proto::DesiredState>| match d {
            Some(d) => format!(
                "The hub now asks generation {}: ceiling {}, acquisition {}.",
                d.generation,
                pages::count(d.ceiling),
                crate::acquisition_name(d.acquisition)
            ),
            None => "Nothing changed: it was already set that way.".to_string(),
        };
        Ok(match steer {
            Steer::Ceiling(ceiling) => {
                ops::set_ceiling(&hub, &principal, &node, ceiling).map(desired)
            }
            Steer::Acquisition(a) => ops::set_acquisition(&hub, &principal, &node, a).map(desired),
            Steer::Pools(pools) => ops::set_pools(&hub, &principal, &node, &pools).map(|change| {
                if !change.changed {
                    return "Nothing changed: it was already set that way.".to_string();
                }
                let mut said = if pools.is_empty() {
                    "Taken out of every pool.".to_string()
                } else {
                    format!("Now in pools {}.", pools.join(", "))
                };
                if !change.lanes_without_node.is_empty() {
                    said.push_str(&format!(
                        " No node can take the work of {}.",
                        change.lanes_without_node.join("; ")
                    ));
                }
                said
            }),
            Steer::Tools(sha256) => match ops::tools(&hub, &principal, &node, Some(&sha256)) {
                Ok(c) => Ok(format!(
                    "Issued the build of the CI tools (command {}). The node's response shows \
                     on this page.",
                    c.id
                )),
                Err(e) if e.is::<NotEnrolled>() || e.is::<MonitoringOnly>() => Err(e),
                // Why the build cannot be issued: the settings name other tools now, it is
                // under way already, the node cannot take one.
                Err(e) => Err(e.context(ToolsRefused)),
            },
            Steer::Command(op) => ops::command(&hub, &principal, &node, op).map(|c| {
                format!(
                    "Issued {} (command {}). The node's response shows on this page.",
                    crate::store::operation_name(&c.op),
                    c.id
                )
            }),
        })
    })
    .await?;
    let said = match done {
        Ok(said) => said,
        Err(e) if e.is::<MonitoringOnly>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e:#}."),
            ));
        }
        Err(e) if e.is::<PoolsRefused>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::BAD_REQUEST,
                &format!("Refused: {e}."),
            ));
        }
        Err(e) if e.is::<NotEnrolled>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::NOT_FOUND,
                "There is no such node.",
            ));
        }
        Err(e) if e.is::<ToolsRefused>() => {
            let why = format!("{:#}", e.root_cause());
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {why}."),
            ));
        }
        Err(e) => return Err(e),
    };
    if !htmx {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        // The node's ID: the router took it as hex.
        resp.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_str(&format!("/node/{id}"))?,
        );
        return Ok(resp);
    }
    Ok(said_so(&said))
}

/// Remove node `id` once the operator confirms, then go to the nodes list: the node's page
/// is gone.
async fn remove_node(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    id: &str,
) -> Result<Response<Body>> {
    let back = format!("/node/{id}");
    let ask = actions::Ask {
        path: format!("{back}/action"),
        back,
        op: "remove".into(),
        what: "Remove this node? The hub unpins its key, ends its session and withdraws its \
               registry access. The host can join again only as a new node, with a new token."
            .into(),
        detail: Html::new(),
        asked: Vec::new(),
    };
    if let Some(asked) = actions::ask_first(&site.questions, layout, htmx, auth, form, &ask)? {
        return Ok(asked);
    }
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let node = id.to_string();
    if !blocking(move || ops::remove_node(&hub, &principal, &node)).await? {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such node.",
        ));
    }
    let mut resp = Response::new(Body::default());
    let to = HeaderValue::from_static(NODES_PATH);
    if htmx {
        resp.headers_mut().insert("hx-redirect", to);
    } else {
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut().insert(header::LOCATION, to);
    }
    Ok(resp)
}

/// For htmx, `said` in the flash, swapped in on its own: the live fragment follows the change.
pub(super) fn said_so(said: &str) -> Response<Body> {
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\">")
        .text(said)
        .raw("</div>");
    actions::swap_none(super::html_response(StatusCode::OK, h))
}

/// `/rollout/<id>/action`'s rollout, if `path` is that for a well-formed ID.
pub(super) fn action_rollout(path: &str) -> Option<&str> {
    path.strip_prefix("/rollout/")?
        .strip_suffix("/action")
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// `POST /rollout/<id>/action`: pause, resume, abort or delete as the operator session's
/// principal, using the admin socket's operation. Like node actions, return a status message
/// for htmx or redirect to `/updates`.
pub(super) async fn rollout_action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &FleetSite,
    id: &str,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(actions::refused(htmx, status, text)),
    };
    let action = match field(&form, "op") {
        Some("pause") => RolloutAction::Pause,
        Some("resume") => RolloutAction::Resume,
        Some("abort") => RolloutAction::Abort,
        Some("delete") => return delete_rollout(ui, site, htmx, &auth, &form, id).await,
        _ => {
            return Ok(actions::refused(
                htmx,
                StatusCode::BAD_REQUEST,
                "No such action.",
            ));
        }
    };
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let rollout = id.to_string();
    let done = blocking(move || {
        // The full ID, as the page names it: a prefix is the CLI's convenience.
        if hub.db.rollout(&rollout)?.is_none() {
            return Ok(None);
        }
        Ok(Some(ops::steer_rollout(&hub, &principal, &rollout, action)))
    })
    .await?;
    let said = match done {
        None => {
            return Ok(actions::refused(
                htmx,
                StatusCode::NOT_FOUND,
                "There is no such rollout.",
            ));
        }
        Some(Ok(r)) => format!(
            "Rollout {} is {}.",
            crate::rollout::short_id(&r.id),
            r.row.state.name()
        ),
        Some(Err(e)) if e.is::<RolloutConflict>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e:#}."),
            ));
        }
        Some(Err(e)) => return Err(e),
    };
    Ok(back_to_rollouts(htmx, &said))
}

/// `op=delete` of `POST /rollout/<id>/action`: delete an ended rollout that updated no node,
/// once the operator has confirmed it. `vk-hub rollout delete` deletes any ended one.
async fn delete_rollout(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    id: &str,
) -> Result<Response<Body>> {
    let hub = ui.hub.clone();
    let rollout = id.to_string();
    let Some(row) = blocking(move || hub.db.rollout(&rollout)).await? else {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such rollout.",
        ));
    };
    // Checked on the question and on its answer, and again where the deletion commits.
    if let Some(kept) = RolloutUndeletable::of(id, &row, DeleteRule::UpdatedNoNode) {
        return Ok(refused_to_delete(htmx, &kept));
    }
    let path = format!("/rollout/{id}/action");
    let mut detail = Html::new();
    detail
        .raw("<p>Rollout <code>")
        .text(crate::rollout::short_id(id))
        .raw("</code> of vk ")
        .text(&row.version)
        .raw(", ")
        .raw(row.state.name())
        .raw(".</p>");
    let ask = actions::Ask {
        path,
        back: ROLLOUTS_PATH.to_string(),
        op: "delete".into(),
        what: "Delete this rollout? The rollout updated no node. Its audit log lines are kept."
            .into(),
        detail,
        asked: Vec::new(),
    };
    if let Some(asked) = actions::ask_first(&site.questions, layout, htmx, auth, form, &ask)? {
        return Ok(asked);
    }
    let (hub, principal, rollout) = (ui.hub.clone(), auth.session.principal(), id.to_string());
    let deleted = blocking(move || {
        Ok(ops::delete_rollout(
            &hub,
            &principal,
            &rollout,
            DeleteRule::UpdatedNoNode,
        ))
    })
    .await?;
    let said = match deleted {
        Ok(Some(r)) => format!(
            "Deleted rollout {} of vk {}.",
            crate::rollout::short_id(&r.id),
            r.row.version
        ),
        // Another operator's confirmation got there first.
        Ok(None) => {
            return Ok(actions::refused(
                htmx,
                StatusCode::NOT_FOUND,
                "There is no such rollout.",
            ));
        }
        Err(e) => match e.downcast::<RolloutUndeletable>() {
            Ok(kept) => return Ok(refused_to_delete(htmx, &kept)),
            Err(e) => return Err(e),
        },
    };
    Ok(back_to_rollouts(htmx, &said))
}

fn refused_to_delete(htmx: bool, kept: &RolloutUndeletable) -> Response<Body> {
    actions::refused(htmx, StatusCode::CONFLICT, &format!("Refused: {kept}."))
}

/// For htmx, `said` in the flash; for a plain form, a redirect to the rollouts' history, which
/// lists the rollout acted on, ended or not, unless it was deleted.
fn back_to_rollouts(htmx: bool, said: &str) -> Response<Body> {
    if !htmx {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static(ROLLOUTS_PATH));
        return resp;
    }
    said_so(said)
}

/// The page around `main`, with the fleet's navigation.
pub(super) fn layout(title: &str, here: &str, auth: &Auth, main: &Html) -> Html {
    pages::frame(
        title,
        here,
        auth,
        &nav(auth.session.role >= Role::Operator, &auth.gitlabs),
        main,
    )
}

/// The fleet's navigation, with a tab for each of `gitlabs`, the GitLab servers by name: an
/// operator's (`users`) has the users page too.
fn nav(users: bool, gitlabs: &[String]) -> Vec<pages::Section> {
    use pages::{Section, Tab, tab};
    let one = |path: &str, label: &'static str| Section {
        label,
        tabs: vec![tab(path, label)],
    };
    let mut admin = vec![tab(super::clients::KEYS_PATH, "API keys")];
    if users {
        admin.push(tab(super::users::PATH, "Users"));
    }
    admin.push(tab("/audit", "Audit"));
    admin.push(tab(super::hub::PATH, "Hub"));
    vec![
        Section {
            label: "Fleet",
            tabs: vec![
                tab(super::utilization::PATH, "Dashboard"),
                Tab {
                    // A node's page, `/node/<id>`.
                    also: &["/node"],
                    ..tab(NODES_PATH, "Compute")
                },
                Tab {
                    // A registry's page, `/registry/<id>`.
                    also: &["/registry"],
                    ..tab(super::registries::PATH, "Storage")
                },
                tab(UPDATES_PATH, "Updates"),
                tab(super::media::PATH, "Media"),
                tab(ROLLOUTS_PATH, "Rollouts"),
                tab(super::settings::PATH, "Settings"),
            ],
        },
        Section {
            label: "GitLab",
            tabs: std::iter::once(tab(super::clients::GITLAB_PATH, "Overview"))
                .chain(
                    gitlabs
                        .iter()
                        .map(|name| tab(&super::clients::server_path(name), name)),
                )
                .collect(),
        },
        one(super::lanes::PATH, "Lanes"),
        one(super::jobs::PATH, "Jobs"),
        one(super::egress::PATH, "Egress"),
        Section {
            label: "Administration",
            tabs: admin,
        },
    ]
}

/// What the fleet's navigation shows of the database ([`NavData`]).
pub(super) async fn nav_data(hub: &Arc<Hub>) -> Result<NavData> {
    let hub = hub.clone();
    blocking(move || nav_read(&hub)).await
}

/// The counts the fleet's navigation shows, by tab path — the New egress rows, the GitLab
/// servers waiting for approval and each server's projects — and the GitLab servers by name.
pub(super) struct NavData {
    pub(super) counts: Vec<(String, u64)>,
    pub(super) gitlabs: Vec<String>,
}

fn nav_read(hub: &Hub) -> Result<NavData> {
    let (servers, mut projects) = hub.db.gitlab_pending_by_instance()?;
    let gitlabs: Vec<String> = hub.db.gitlabs()?.into_iter().map(|(n, _)| n).collect();
    let mut counts = vec![
        (
            super::egress::PATH.to_string(),
            hub.db.egress_new(crate::now_secs())?,
        ),
        (super::clients::GITLAB_PATH.to_string(), servers),
    ];
    for name in &gitlabs {
        let n = projects.remove(name).unwrap_or(0);
        counts.push((super::clients::server_path(name), n));
    }
    Ok(NavData { counts, gitlabs })
}

/// `render`, followed by the navigation's counts for the page to swap in out of band: each live
/// page of the fleet keeps them current, within a [`crate::server::HEARTBEAT`] of a change it
/// does not follow itself.
fn counted(hub: &Arc<Hub>, render: sse::Render) -> sse::Render {
    let counts = counts_oob(hub);
    Arc::new(move || Ok(render()? + &counts()?))
}

/// The navigation's counts alone, for a page to swap in out of band ([`counted`]).
fn counts_oob(hub: &Arc<Hub>) -> sse::Render {
    let hub = hub.clone();
    Arc::new(move || {
        let data = nav_read(&hub)?;
        Ok(pages::counts_oob(&nav(false, &data.gitlabs), &data.counts).into_string())
    })
}

/// `/keys`' and `/gitlab`'s events, each fragment followed by the navigation's counts
/// ([`counted`]): a page swaps in its own alone.
fn clients_events(hub: &Arc<Hub>, steer: bool) -> sse::Events {
    super::clients::events(hub, steer)
        .iter()
        .map(|(name, render)| (*name, counted(hub, render.clone())))
        .collect()
}

/// `events` with the navigation's counts after the first, the page's fragment ([`counted`]).
fn counted_events(hub: &Arc<Hub>, events: sse::Events) -> sse::Events {
    events
        .iter()
        .enumerate()
        .map(|(i, (name, render))| match i {
            0 => (*name, counted(hub, render.clone())),
            _ => (*name, render.clone()),
        })
        .collect()
}

/// [`NODES_PATH`]: the nodes table.
fn nodes(auth: &Auth, nodes: &[NodeView], now: u64) -> Html {
    let mut main = Html::new();
    main.raw("<h1>Nodes</h1>")
        .raw("<div id=\"nodes\" hx-ext=\"sse\" sse-connect=\"/events/nodes\" sse-swap=\"nodes\" sse-close=\"close\">")
        .html(&nodes_table(nodes, now))
        .raw("</div>");
    if auth.session.role >= Role::Operator {
        token_form(&mut main, auth);
    }
    layout("Nodes", NODES_PATH, auth, &main)
}

/// An operator's enrollment form, outside the live fragment. A plain POST returns the token
/// on its own page so it is not sent to every viewer in a shared fragment.
fn token_form(h: &mut Html, auth: &Auth) {
    h.raw("<section><h2>Enroll a node</h2><form method=\"post\" action=\"")
        .raw(TOKEN_PATH)
        .raw("\">");
    pages::csrf_field(h, auth);
    h.raw("<label>Valid for <select name=\"ttl\">");
    for (secs, label) in TOKEN_TTLS {
        h.raw("<option value=\"")
            .text(secs.to_string())
            .raw("\">")
            .text(label)
            .raw("</option>");
    }
    h.raw("</select></label>")
        .raw("<button class=\"primary\">Issue an enrollment token</button></form>")
        .raw("<p class=\"sub\">Single-use. The node redeems the token with ")
        .raw("<code>vk node join</code>, which pins the node's key. The token is shown only ")
        .raw("once.</p></section>");
}

/// `POST /tokens`: issue a single-use enrollment token, audited as the operator's session
/// principal. Show it once with redemption instructions; store only its hash and never log it.
pub(super) async fn create_token(req: Request<Incoming>, ui: &Ui) -> Result<Response<Body>> {
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(message(status, text)),
    };
    let Some(ttl) = field(&form, "ttl")
        .and_then(|t| t.parse::<u64>().ok())
        .filter(|t| TOKEN_TTLS.iter().any(|(secs, _)| secs == t))
    else {
        return Ok(message(
            StatusCode::BAD_REQUEST,
            "Refused: not one of the form's lifetimes.",
        ));
    };
    let kind = match field(&form, "kind") {
        None | Some("node") => crate::store::TokenKind::Node,
        Some("registry") => crate::store::TokenKind::Registry,
        Some("gitlab") => crate::store::TokenKind::Gitlab,
        Some(_) => {
            return Ok(message(
                StatusCode::BAD_REQUEST,
                "Refused: a token enrolls a node, a registry or a GitLab relay.",
            ));
        }
    };
    let (hub, principal) = (ui.hub.clone(), auth.session.principal());
    let (token, expires_at) = blocking(move || {
        hub.db.create_token_for(
            kind,
            std::time::Duration::from_secs(ttl),
            None,
            &principal,
            crate::now_secs(),
        )
    })
    .await?;
    eprintln!(
        "vk-hub: ui: {} issued a {} enrollment token valid for {ttl}s",
        auth.session.principal(),
        kind.name()
    );
    match kind {
        crate::store::TokenKind::Registry => {
            return Ok(page(registry_token(ui, &auth, &token, expires_at)));
        }
        crate::store::TokenKind::Gitlab => {
            return Ok(page(relay_token(ui, &auth, &token, expires_at)));
        }
        _ => {}
    }
    let mut main = Html::new();
    main.raw("<h1>Enrollment token</h1><p>Single-use, valid until ");
    pages::at(&mut main, expires_at)
        .raw(". It is shown only once, so copy it now.</p><pre>")
        .text(&token)
        .raw("</pre><p>On the node, run the command below as root, then paste the token and ")
        .raw("press Enter. The command reads the token on stdin. It sets up the host for the ")
        .raw("user the node runs as. If needed, it creates that user. It gives the user ")
        .raw("<code>/dev/kvm</code> and the state dir. Then it enrolls the node and runs it as ")
        .raw("a service:</p><pre>");
    let url = |h: &mut Html| {
        match &ui.hub.node_url {
            Some(url) => h.text(url),
            None => h.raw("&lt;hub-url&gt;"),
        };
    };
    main.raw("vk node join ");
    url(&mut main);
    main.raw(" --token - --user gitlab-runner --service</pre>")
        .raw("<p class=\"sub\">If the host is already enrolled, add <code>--replace</code>. ")
        .raw("<code>join</code> then moves the old identity aside and prints the old node's ")
        .raw("ID. Remove that node with <code>vk-hub nodes remove &lt;id&gt;</code> on the hub. ")
        .raw("To enroll without root, run <code>vk node join ");
    url(&mut main);
    main.raw(" --token -</code> as the user itself, then <code>vk node service install</code>. ")
        .raw("Because the token is read on stdin, it stays out of the shell's history and the ")
        .raw("process list.</p>")
        .raw("<p><a href=\"/nodes\">Back to the nodes</a></p>");
    Ok(page(layout("Enrollment token", NODES_PATH, &auth, &main)))
}

/// The page showing a registry's enrollment token once, with how to redeem it.
fn registry_token(ui: &Ui, auth: &Auth, token: &str, expires_at: u64) -> Html {
    let mut main = Html::new();
    main.raw("<h1>Registry enrollment token</h1><p>Single-use, valid until ");
    pages::at(&mut main, expires_at)
        .raw(". It is shown only once, so copy it now.</p><pre>")
        .text(token)
        .raw("</pre><p>On the registry's host, run this as the user that runs ")
        .raw("<code>vk-registry serve</code>, then paste the token and press Enter:</p>")
        .raw("<pre>vk-registry join ");
    match &ui.hub.node_url {
        Some(url) => main.text(url),
        None => main.raw("&lt;hub-url&gt;"),
    };
    main.raw(" --token -</pre><p class=\"sub\">Add <code>--config</code> as you would for ")
        .raw("<code>serve</code>. A running <code>serve</code> connects within a minute. ")
        .raw("<code>vk-registry leave</code> undoes the enrollment.</p>")
        .raw("<p><a href=\"/registries\">Back to the registries</a></p>");
    layout("Registry enrollment token", "/registries", auth, &main)
}

/// The page showing a GitLab relay's enrollment token once, with the `vk-gitlab join` that
/// redeems it.
fn relay_token(ui: &Ui, auth: &Auth, token: &str, expires_at: u64) -> Html {
    let mut main = Html::new();
    main.raw("<h1>Relay enrollment token</h1><p>Single-use, valid until ");
    pages::at(&mut main, expires_at)
        .raw(". It is shown only once, so copy it now.</p><pre>")
        .text(token)
        .raw("</pre><p>On the relay's host, run this as the user that runs ")
        .raw("<code>vk-gitlab run</code>, then paste the token and press Enter:</p>")
        .raw("<pre>vk-gitlab join ");
    match &ui.hub.node_url {
        Some(url) => main.text(url),
        None => main.raw("&lt;hub-url&gt;"),
    };
    main.raw(" --token -</pre><p class=\"sub\">You can add these options:</p><ul>")
        .raw("<li><code>--config</code>, as you would for <code>run</code>.</li>")
        .raw("<li><code>--ca &lt;file&gt;</code>, if the system's roots do not verify the hub's ")
        .raw("certificate.</li>")
        .raw("<li><code>--replace</code>, to enroll an already enrolled relay as a new one.</li>")
        .raw("</ul><p class=\"sub\">The relay's config names its GitLab server in ")
        .raw("<code>[gitlab] url</code>. That server waits for approval on GitLab's Overview ")
        .raw("until an operator gives it a name. Because the token is read on stdin, it stays ")
        .raw("out of the shell's history and the process list.</p>")
        .raw("<p><a href=\"")
        .raw(super::clients::GITLAB_PATH)
        .raw("\">Back to GitLab</a></p>");
    layout(
        "Relay enrollment token",
        super::clients::GITLAB_PATH,
        auth,
        &main,
    )
}

// Columns with custom rendering in `vk-hub nodes` and `vk workloads` (a node's VMs
// here, the host's in local mode). Name checks make a reordering fail to build.
const NODE_ID: usize = 0;
const NODE_NAME: usize = 1;
const NODE_REACH: usize = 2;
const NODE_STATE: usize = 3;
const NODE_SYNC: usize = 7;
const NODE_LAST_SEEN: usize = 9;
const NODE_VK: usize = 10;
pub(super) const VM_KIND: usize = 0;
pub(super) const VM_ID: usize = 1;
pub(super) const VM_FOR: usize = 2;
pub(super) const VM_PID: usize = 3;
const VM_RESERVED: usize = 5;
const VM_IN_USE: usize = 6;
pub(super) const VM_STARTED: usize = 7;
const _: () = {
    let nodes = &crate::NODE_COLUMNS;
    assert!(column_is(nodes, NODE_ID, "ID") && column_is(nodes, NODE_NAME, "NAME"));
    assert!(column_is(nodes, NODE_REACH, "REACH"));
    assert!(column_is(nodes, NODE_STATE, "STATE") && column_is(nodes, NODE_SYNC, "SYNC"));
    assert!(column_is(nodes, NODE_LAST_SEEN, "LAST SEEN") && column_is(nodes, NODE_VK, "VK"));
    let vms = &crate::workloads::COLUMNS;
    assert!(column_is(vms, VM_KIND, "KIND") && column_is(vms, VM_ID, "ID"));
    assert!(column_is(vms, VM_FOR, "FOR"));
    assert!(column_is(vms, VM_PID, "PID") && column_is(vms, 4, "CPUS"));
    assert!(column_is(vms, VM_RESERVED, "RESERVED") && column_is(vms, VM_IN_USE, "IN USE"));
    assert!(column_is(vms, VM_STARTED, "STARTED"));
};

/// The badge opening a node's reach: up or down.
fn reach_badge(connected: bool) -> &'static str {
    if connected {
        "<span class=\"badge ok\">"
    } else {
        "<span class=\"badge bad\">"
    }
}

/// The badge opening a node's state, coloured by where it stands: in service, out of it for
/// a while, under maintenance, or taken out until an operator says otherwise.
fn state_badge(v: &NodeView) -> &'static str {
    use vk_hub_proto::NodeState;
    if v.monitoring_only() {
        return "<span class=\"badge\">";
    }
    match v.report.as_ref().and_then(|r| r.state) {
        Some(NodeState::Ready) => "<span class=\"badge ok\">",
        Some(NodeState::Draining | NodeState::Drained) => "<span class=\"badge warn\">",
        Some(NodeState::Maintenance | NodeState::Validating) => "<span class=\"badge busy\">",
        Some(NodeState::Quarantined) => "<span class=\"badge bad\">",
        None => "<span class=\"badge\">",
    }
}

/// The nodes table, with the columns of `vk-hub nodes`.
fn nodes_table(nodes: &[NodeView], now: u64) -> Html {
    let mut h = Html::new();
    if nodes.is_empty() {
        h.raw("<p class=\"empty\">No node has enrolled yet. To enroll one, an operator issues ")
            .raw("a token for <code>vk node join</code> below, or with ")
            .raw("<code>vk-hub token create</code>.</p>");
        return h;
    }
    h.raw("<table class=\"grid\"><thead><tr>");
    header_cells(&mut h, &crate::NODE_COLUMNS);
    h.raw("</tr></thead><tbody>");
    for n in nodes {
        let mut cells = crate::node_cells(n, now);
        // LAST SEEN, in the page's steps rather than the CLI's seconds.
        cells[NODE_LAST_SEEN] = n
            .last_seen
            .map_or_else(|| "never".to_string(), |t| age(now, t));
        h.raw("<tr class=\"")
            .raw(if n.connected { "up" } else { "down" })
            .raw("\">");
        for (i, (cell, column)) in cells.iter().zip(crate::NODE_COLUMNS).enumerate() {
            open_cell(&mut h, column);
            match i {
                // The ID, short, and the name, both leading to the node's page; the ID is
                // one the hub issued and the router checks as hex.
                NODE_ID | NODE_NAME => {
                    h.raw("<a href=\"/node/").text(&n.id).raw("\">");
                    if i == NODE_ID {
                        h.raw("<code>")
                            .text(n.id.get(..8).unwrap_or(&n.id))
                            .raw("</code>");
                    } else {
                        h.node(cell);
                    }
                    h.raw("</a>");
                }
                NODE_REACH => {
                    h.raw(reach_badge(n.connected)).text(cell).raw("</span>");
                }
                // What the node sent: its state, its version and the one it is updating to.
                NODE_STATE => {
                    h.raw(state_badge(n)).node(cell).raw("</span>");
                }
                NODE_VK => {
                    h.node(cell);
                }
                NODE_LAST_SEEN => {
                    match n.last_seen {
                        Some(t) => pages::time(&mut h, t, cell),
                        None => h.text(cell),
                    };
                }
                _ => {
                    h.text(cell);
                }
            }
            h.raw("</td>");
        }
        h.raw("</tr>");
    }
    h.raw("</tbody></table>");
    h
}

/// A node page's views: `/node/<id>` and `?tab=usage`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeTab {
    /// What it reports, what the hub asks of it, and its steering.
    Overview,
    /// Its last hour of CPU, memory, storage, network and jobs.
    Usage,
}

impl NodeTab {
    const ALL: [(NodeTab, &'static str, &'static str); 2] = [
        (NodeTab::Overview, "", "Overview"),
        (NodeTab::Usage, "?tab=usage", "Usage"),
    ];

    fn of(query: Option<&str>) -> Self {
        let query = super::decode_form(query.unwrap_or("").as_bytes());
        match field(&query, "tab") {
            Some("usage") => NodeTab::Usage,
            _ => NodeTab::Overview,
        }
    }
}

/// Node `id`'s name and tabs, marking `here` as current.
fn node_heading(h: &mut Html, id: &str, hostname: &str, here: NodeTab) {
    h.raw("<h1>").node(hostname).raw("</h1>");
    h.raw("<nav class=\"tabs\" aria-label=\"Node views\">");
    for (t, suffix, label) in NodeTab::ALL {
        h.raw("<a href=\"/node/")
            .text(id)
            .raw(suffix)
            .raw("\"")
            .raw(if t == here {
                " aria-current=\"page\""
            } else {
                ""
            })
            .raw(">")
            .raw(label)
            .raw("</a>");
    }
    h.raw("</nav>");
}

/// `/node/<id>?tab=usage`, its node's `row` and what it charts.
fn node_usage(auth: &Auth, id: &str, row: &NodeRow, view: &super::usage::View) -> Html {
    let mut main = Html::new();
    node_heading(&mut main, id, &row.hostname, NodeTab::Usage);
    super::usage::ranges(&mut main, &format!("/node/{id}"), view.range());
    main.raw("<div id=\"detail\" hx-ext=\"sse\" sse-connect=\"/events/node/")
        .text(id)
        .raw("?")
        .text(super::usage::query(view.range()))
        .raw("\" sse-swap=\"node\" sse-close=\"close\">")
        .html(&usage_detail(row, view))
        .raw("</div>");
    layout(&row.hostname, NODES_PATH, auth, &main)
}

/// A node's *Usage* tab below its name, tabs and ranges.
fn usage_detail(row: &NodeRow, view: &super::usage::View) -> Html {
    let mut h = Html::new();
    view.section(&mut h, &super::usage::Host::node(row.inventory.as_ref()));
    h
}

/// `/node/<id>`.
///
/// The node's ID goes into `sse-connect` and the forms' paths: it is one the hub issued, and
/// the router takes only hex for one.
fn node(auth: &Auth, detail: &NodeDetail, now: u64) -> Html {
    let id = &detail.view.id;
    let mut main = Html::new();
    node_heading(&mut main, id, &detail.view.hostname, NodeTab::Overview);
    let csrf = steer_token(auth);
    if csrf.is_some() && !detail.view.monitoring_only() {
        // Outside the live fragment, so an update never clears what an action said.
        main.raw("<div id=\"flash\"></div>");
    }
    main.raw("<div id=\"detail\" hx-ext=\"sse\" sse-connect=\"/events/node/")
        .text(id)
        .raw("\" sse-swap=\"node\" sse-close=\"close\">")
        .html(&node_detail(detail, now, csrf))
        .raw("</div>");
    layout(&detail.view.hostname, NODES_PATH, auth, &main)
}

/// The session's CSRF token for node actions, or `None` to omit unauthorized controls.
fn steer_token(auth: &Auth) -> Option<&str> {
    (auth.session.role >= Role::Operator).then_some(auth.csrf.as_str())
}

/// One action of a node page's steering panel: its `op`, its button, and what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Act {
    op: &'static str,
    label: &'static str,
    does: &'static str,
}

const PAUSE: Act = Act {
    op: "stop",
    label: "Pause intake",
    does: "Take no new jobs. The running jobs finish.",
};
const RESUME: Act = Act {
    op: "resume",
    label: "Resume intake",
    does: "Take new jobs again.",
};
const LIFT: Act = Act {
    op: "lift-ceiling",
    label: "Remove the limit",
    does: "Let the node decide how many jobs it runs at once.",
};
const DRAIN: Act = Act {
    op: "drain",
    label: "Drain",
    does: "Finish the running jobs and take no new ones, for maintenance.",
};
const STAY_DRAINED: Act = Act {
    op: "drain",
    label: "Stay drained",
    does: "Keep the node drained once the update or reset ends.",
};
const UNDRAIN: Act = Act {
    op: "undrain",
    label: "Undrain",
    does: "Return to service and take jobs again.",
};
const QUARANTINE: Act = Act {
    op: "quarantine",
    label: "Quarantine",
    does: "Take the node out of service until you release it. The node takes no jobs, \
           updates or resets. Use this for a node you no longer trust.",
};
const RELEASE: Act = Act {
    op: "release",
    label: "Release",
    does: "Return the node to service, drained if it was drained before.",
};
const RESET: Act = Act {
    op: "reset",
    label: "Reset",
    does: "Cleans the node, after asking you to confirm: drains it, stops processes left by \
           past jobs, deletes their job directories and idle checkouts, and evicts idle cached \
           images unless \"Keep cached images\" is ticked.",
};
const REMOVE: Act = Act {
    op: "remove",
    label: "Remove",
    does: "Forgets the node, after asking you to confirm: unpins its key and ends its session. \
           The host can join again only as a new node, with a new token.",
};

/// A node page's steering, by group: where the node stands on each thing an operator
/// steers, and the actions that apply from there. Every action posts to the same route
/// whatever is offered: the hub and the node refuse what does not apply, as they would from
/// `vk-hub nodes`; the panel offers what makes sense now.
struct Panel {
    /// Why some of the node's steering does not apply, if it does not.
    note: Option<&'static str>,
    intake: String,
    intake_acts: Vec<Act>,
    limit: String,
    /// How many jobs the hub has placed on the node, against the limit: for a node that
    /// takes placed jobs, from a hub that places them.
    placed: Option<String>,
    /// Why the node takes none of the hub's jobs: a gitlab-runner of its own.
    own_runner: Option<String>,
    lift: Option<Act>,
    maintenance: &'static str,
    maintenance_acts: Vec<Act>,
    danger_acts: Vec<Act>,
}

impl Panel {
    fn of(v: &NodeView) -> Panel {
        use vk_hub_proto::NodeState;
        let report = v.report.as_ref();
        let state = report.and_then(|r| r.state);
        let external = report.and_then(|r| r.runner) == Some(RunnerMode::External);
        let own_runner = report
            .and_then(|r| r.placed.as_ref())
            .and_then(|p| p.runner.as_deref());
        // A node that says it runs no gitlab-runner of its own runs only the hub's jobs; one
        // older than saying so may run an external runner.
        let external_runner = external
            && report
                .and_then(|r| r.placed.as_ref())
                .is_none_or(|p| p.runner.is_some());
        let paused = v
            .desired
            .as_ref()
            .is_some_and(|d| d.acquisition == Acquisition::Stop);
        let ceiling = v.desired.as_ref().and_then(|d| d.ceiling);
        let effective = report.and_then(|r| r.concurrency).and_then(|c| c.effective);

        let stopped = match state {
            _ if paused => Some(": intake paused"),
            Some(NodeState::Ready) | None => None,
            Some(NodeState::Draining) => Some(" while draining"),
            Some(NodeState::Drained) => Some(" while drained"),
            Some(NodeState::Maintenance) => Some(" while under maintenance"),
            Some(NodeState::Validating) => Some(" while checking itself"),
            Some(NodeState::Quarantined) => Some(" while quarantined"),
        };
        let intake = match stopped {
            None => "Taking new jobs".to_string(),
            // Its own runner, external, is all it runs, and nothing the hub says stops it.
            Some(why) if external && own_runner.is_some() => {
                let what = if paused {
                    "Intake paused".to_string()
                } else {
                    format!("Intake stopped{why}")
                };
                format!("{what}, but the external runner may still take jobs")
            }
            // A node that does not say whether it runs one may run the hub's jobs beside it.
            Some(why) if external_runner => {
                format!("Not taking the hub's jobs{why}. The external runner may still take jobs")
            }
            Some(why) => format!("Not taking new jobs{why}"),
        };
        let intake_acts = if paused { vec![RESUME] } else { vec![PAUSE] };
        let mut limit = match ceiling {
            Some(n) => format!("Max concurrent jobs: {n}"),
            None => "Max concurrent jobs: no limit from the hub".to_string(),
        };
        if let Some(n) = effective {
            limit.push_str(&format!(" (running at most {n} now)"));
        }
        let placed = v
            .placed
            .filter(|_| v.protocol.is_some_and(|p| p >= vk_hub_proto::JOBS) && own_runner.is_none())
            .map(
                |placed| match crate::jobs::placed_cap(v.desired.as_ref(), report) {
                    Some(n) if ceiling.is_some_and(|c| c <= n) => {
                        format!("Placed by the hub: {placed} of {n}")
                    }
                    Some(n) => format!("Placed by the hub: {placed} of {n} (the node's own limit)"),
                    None => format!("Placed by the hub: {placed}"),
                },
            );

        let maintenance = match state {
            None => "State not reported yet",
            Some(NodeState::Ready) => "In service",
            Some(NodeState::Draining) if external => {
                "Draining: finishing the hub's jobs here, taking none of them"
            }
            Some(NodeState::Draining) => "Draining: finishing its running jobs, taking no new ones",
            Some(NodeState::Drained) if external => "Drained: none of the hub's jobs running here",
            Some(NodeState::Drained) => "Drained: no jobs running, none taken",
            Some(NodeState::Maintenance) => "Under maintenance: an update or a reset is under way",
            Some(NodeState::Validating) => "Checking itself after maintenance",
            Some(NodeState::Quarantined) if external => {
                "Quarantined: taking none of the hub's jobs until released"
            }
            Some(NodeState::Quarantined) => "Quarantined: out of service until released",
        };
        let maintenance_acts = match state {
            None => vec![DRAIN, UNDRAIN],
            Some(NodeState::Ready) => vec![DRAIN],
            Some(NodeState::Maintenance | NodeState::Validating) => vec![STAY_DRAINED],
            Some(NodeState::Draining | NodeState::Drained) => vec![UNDRAIN],
            Some(NodeState::Quarantined) => Vec::new(),
        };
        // Refuse resets with an external runner: it may still use what a reset deletes.
        let mut danger_acts = match state {
            Some(NodeState::Quarantined) => vec![RELEASE],
            None => vec![QUARANTINE, RELEASE],
            Some(_) => vec![QUARANTINE],
        };
        if !external
            && matches!(
                state,
                None | Some(NodeState::Ready | NodeState::Draining | NodeState::Drained)
            )
        {
            danger_acts.push(RESET);
        }
        danger_acts.push(REMOVE);
        let note = match (external, external_runner) {
            (true, true) => Some(
                "This node's runner is external. Pausing intake, draining and quarantining do \
                 not stop the runner, and it may still take jobs. Resets are refused.",
            ),
            (true, false) => Some(
                "This node sets [node] runner = \"external\", so resets are refused. A host \
                 with no runner should say so with runner = \"none\".",
            ),
            (false, _) => None,
        };
        Panel {
            note,
            intake,
            intake_acts,
            limit,
            placed,
            // Said only by a hub that places jobs.
            own_runner: own_runner.filter(|_| v.placed.is_some()).map(|why| {
                format!(
                    "Takes none of the hub's jobs. This host runs its own gitlab-runner with the \
                     vk executor ({why})"
                )
            }),
            lift: ceiling.map(|_| LIFT),
            maintenance,
            maintenance_acts,
            danger_acts,
        }
    }

    /// Every action offered, in the panel's order, the limit's own form first.
    #[cfg(test)]
    fn ops(&self) -> Vec<&'static str> {
        std::iter::once("ceiling")
            .chain(self.intake_acts.iter().map(|a| a.op))
            .chain(self.lift.iter().map(|a| a.op))
            .chain(self.maintenance_acts.iter().map(|a| a.op))
            .chain(self.danger_acts.iter().map(|a| a.op))
            .collect()
    }
}

/// Show the node's state and, given an operator's `csrf`, applicable actions with explanations.
/// Viewers see only the state. The live fragment keeps actions current; `hx-preserve` keeps
/// the limit and pools inputs and the reset's "Keep cached images" box through updates,
/// including edits in progress. Forms support htmx and plain submission.
fn steer_panel(h: &mut Html, v: &NodeView, csrf: Option<&str>) {
    let p = Panel::of(v);
    let path = format!("/node/{}/action", v.id);
    let act = |h: &mut Html, a: &Act, class: &'static str| {
        let Some(csrf) = csrf else { return };
        form_open(h, &path, csrf);
        h.raw("<input type=\"hidden\" name=\"op\" value=\"")
            .raw(a.op)
            .raw("\"><button")
            .raw(class)
            .raw(">")
            .raw(a.label)
            .raw("</button>");
        if a.op == RESET.op {
            h.raw("<label><input id=\"keep-images\" type=\"checkbox\" name=\"keep_images\" ")
                .raw("value=\"yes\" hx-preserve=\"true\"> Keep cached images</label>");
        }
        h.raw("<span class=\"does\">")
            .raw(a.does)
            .raw("</span></form>");
    };
    h.raw("<section class=\"steer\"><h2>Steering</h2>");
    if let Some(note) = p.note {
        h.raw("<p class=\"sub\">").raw(note).raw("</p>");
    }
    h.raw("<div class=\"groups\"><div class=\"group\"><h3>Job intake</h3><p class=\"now\">")
        .text(&p.intake)
        .raw("</p>");
    for a in &p.intake_acts {
        act(h, a, "");
    }
    h.raw("<p class=\"now\">").text(&p.limit).raw("</p>");
    for line in p.placed.iter().chain(&p.own_runner) {
        h.raw("<p class=\"now\">").text(line).raw("</p>");
    }
    if let Some(csrf) = csrf {
        // No placeholder: hx-preserve would keep the first render's, stale after a change.
        form_open(h, &path, csrf);
        h.raw("<input type=\"hidden\" name=\"op\" value=\"ceiling\">")
            .raw("<label for=\"ceiling\">Max concurrent jobs</label>")
            .raw("<input id=\"ceiling\" type=\"number\" name=\"ceiling\" min=\"1\" required ")
            .raw("hx-preserve=\"true\"><button>Set the limit</button><span class=\"does\">")
            .raw("Run at most this many jobs at once on this node. The limit applies to the ")
            .raw("node's runner's jobs, or to the jobs the hub places here.</span></form>");
    }
    if let Some(a) = &p.lift {
        act(h, a, "");
    }
    h.raw("</div>");
    pools_group(h, v, &path, csrf);
    h.raw("<div class=\"group maintenance\"><h3>Maintenance</h3><p class=\"now\">")
        .raw(p.maintenance)
        .raw("</p>");
    for a in &p.maintenance_acts {
        act(h, a, "");
    }
    h.raw("</div>");
    if csrf.is_some() && !p.danger_acts.is_empty() {
        h.raw("<div class=\"group danger\"><h3>Danger zone</h3>");
        for a in &p.danger_acts {
            act(h, a, " class=\"danger\"");
        }
        h.raw("</div>");
    }
    h.raw("</div></section>");
}

/// The steering panel's pools: those the node is in, which placed jobs and capacity rules name
/// it by, and, given an operator's `csrf`, their editor posting to `path`.
fn pools_group(h: &mut Html, v: &NodeView, path: &str, csrf: Option<&str>) {
    h.raw("<div class=\"group\"><h3>Pools</h3><p class=\"now\">");
    if v.pools.is_empty() {
        h.raw("In no pool");
    } else {
        h.raw("In pools ").text(v.pools.join(", "));
    }
    h.raw("</p>");
    if let Some(csrf) = csrf {
        pools_form(h, &v.pools, path, csrf);
    }
    h.raw("</div>");
}

/// The form replacing a node's `pools`, posting to `path` with the session's CSRF token
/// `csrf`.
fn pools_form(h: &mut Html, pools: &[String], path: &str, csrf: &str) {
    // Filled with the pools it is in, and preserved through updates while they stay so: the
    // ID names them, so a change of pools brings the new ones in.
    let joined = pools.join(", ");
    let id = pages::preserved_id("pools", &joined);
    form_open(h, path, csrf);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"pools\">")
        .raw("<label for=\"")
        .text(&id)
        .raw("\">Pools</label><input id=\"")
        .text(&id)
        .raw("\" type=\"text\" name=\"pools\" spellcheck=\"false\" hx-preserve=\"true\" ")
        .raw("value=\"")
        .text(&joined)
        .raw("\"><button>Set pools</button><span class=\"does\">Comma- or space-separated. ")
        .raw("The list replaces the node's pools. An empty list takes the node out of every ")
        .raw("pool. Placed jobs and capacity rules name nodes by pool.</span></form>");
}

/// The opening of a steering form posting to `path`, by htmx or as a plain form, with the
/// session's CSRF token `csrf`.
pub(super) fn form_open(h: &mut Html, path: &str, csrf: &str) {
    h.raw("<form class=\"act\" method=\"post\" action=\"")
        .text(path)
        .raw("\" hx-post=\"")
        .text(path)
        .raw("\" hx-swap=\"none\">");
    pages::csrf_input(h, csrf);
}

/// How long before `now` the instant `then` was, in steps of a heartbeat under a minute:
/// what a page shows moves only when it has something to say, not every second.
pub(super) fn age(now: u64, then: u64) -> String {
    let step = HEARTBEAT.as_secs().max(1);
    let secs = now.saturating_sub(then);
    match secs {
        _ if secs < step => "just now".to_string(),
        0..60 => format!("{}s ago", secs / step * step),
        _ => format!("{} ago", crate::human_duration(crate::ago(now, then))),
    }
}

/// The instant `then` as a [`pages::time`], with its [`age`] at `now` as fallback text.
pub(super) fn time_ago(h: &mut Html, now: u64, then: u64) -> &mut Html {
    pages::time(h, then, &age(now, then))
}

/// [`time_ago`] as a standalone fragment.
fn time_ago_html(now: u64, then: u64) -> Html {
    let mut h = Html::new();
    time_ago(&mut h, now, then);
    h
}

/// A node page's fragment once the node has been removed.
fn gone() -> Html {
    let mut h = Html::new();
    h.raw("<p class=\"empty\">This node has been removed from the hub.</p>");
    h
}

/// A node's page below its name: everything the hub knows of it, and its steering panel,
/// with its actions given `csrf`, an operator's token.
fn node_detail(d: &NodeDetail, now: u64, csrf: Option<&str>) -> Html {
    let v = &d.view;
    let mut h = Html::new();
    h.raw("<p class=\"sub\"><code>")
        .text(&v.id)
        .raw("</code> · ")
        .raw(reach_badge(v.connected))
        .raw(if v.connected {
            "connected"
        } else {
            "unreachable"
        })
        .raw("</span> · last seen ");
    match v.last_seen {
        Some(t) => time_ago(&mut h, now, t),
        None => h.raw("never"),
    };
    if let Some(a) = v.address {
        h.raw(" from <code>").text(a.to_string()).raw("</code>");
    }
    if let Some(user) = &v.user {
        h.raw(" · runs as <code>").text(user).raw("</code>");
    }
    h.raw("</p>");

    if !v.monitoring_only() {
        steer_panel(&mut h, v, csrf);
    }
    steering(&mut h, d, now);

    let heartbeat = d.row.heartbeat.as_ref();
    section(&mut h, "Load");
    if v.without_egress_rules {
        kv(
            &mut h,
            "Takes no placed jobs",
            "the hub's egress rules are on ([jobs] egress_rules), and this node does not \
             enforce them",
        );
    }
    if v.without_job_build_cache {
        kv(
            &mut h,
            "Takes no placed jobs",
            "the hub requires job build caches ([jobs] require_job_build_cache), and this \
             node does not cache builds by the job's scope",
        );
    }
    if let Some(why) = &v.last_refusal {
        kv_node(&mut h, "Refuses reservations", why);
    }
    match heartbeat {
        None => kv(&mut h, "Heartbeat", "none yet"),
        Some(hb) => {
            if let Some(at) = d.row.heartbeat_at {
                kv_html(&mut h, "Heartbeat", &time_ago_html(now, at));
            }
            match &hb.admission {
                Some(a) => {
                    kv(
                        &mut h,
                        "Admitted memory",
                        &format!(
                            "{} of {}",
                            mib(a.committed_mib),
                            a.budget_mib.map_or_else(|| "no budget".to_string(), mib)
                        ),
                    );
                    if let Some(c) = a.committed_cpus {
                        kv(
                            &mut h,
                            "Admitted vCPUs",
                            &format!(
                                "{c} of {}",
                                a.cpu_budget
                                    .map_or_else(|| "no budget".to_string(), |b| b.to_string())
                            ),
                        );
                    }
                    kv(
                        &mut h,
                        "Jobs",
                        &format!("{} admitted, {} waiting", a.running, a.waiting),
                    );
                }
                None => kv(&mut h, "Admission", "unreadable"),
            }
            kv(
                &mut h,
                "Memory available",
                &hb.mem_available_mib
                    .map_or_else(dash, |m| rough_bytes(m.saturating_mul(1 << 20))),
            );
            kv(
                &mut h,
                "Concurrency asked of the runner",
                &count(hb.desired_concurrency),
            );
        }
    }
    end_section(&mut h);

    workloads(&mut h, d.workloads.as_ref());

    if let Some(settings) = v.report.as_ref().and_then(|r| r.settings.as_ref()) {
        settings_section(&mut h, settings);
    }
    updates_section(&mut h, v);
    super::tools::node_section(&mut h, &d.tools, &v.id, csrf, !v.monitoring_only(), now);

    let inventory = d.row.inventory.as_ref();
    section(&mut h, "Hardware");
    match inventory {
        None => kv(&mut h, "Inventory", "none yet"),
        Some(inv) => {
            let hw = &inv.hardware;
            kv(&mut h, "CPUs", &hw.cpus.to_string());
            kv_node(&mut h, "CPU model", hw.cpu_model.as_deref().unwrap_or("-"));
            kv(&mut h, "Memory", &hw.mem_total_mib.map_or_else(dash, mib));
            for m in &hw.memory_nodes {
                kv(
                    &mut h,
                    &format!("memory node {}", m.id),
                    &format!("{} CPUs, {}", m.cpus, mib(m.mem_total_mib)),
                );
            }
            for c in &hw.checks {
                h.raw("<tr><th>Check ").node(&c.name).raw("</th><td>");
                if c.ok {
                    h.raw("ok");
                } else {
                    h.raw("failed: ").node(&c.detail);
                }
                h.raw("</td></tr>");
            }
        }
    }
    end_section(&mut h);

    if let Some(inv) = inventory {
        h.raw("<section><h2>Storage</h2>");
        if inv.storage.is_empty() {
            h.raw("<p class=\"empty\">none reported</p>");
        } else {
            h.raw("<table class=\"grid\"><thead><tr><th>role</th><th>path</th><th>device</th>")
                .raw("<th>size</th><th>kind</th><th>speed</th><th>free</th>")
                .raw("<th>free inodes</th></tr></thead><tbody>");
            for fs in &inv.storage {
                let usage = heartbeat.and_then(|hb| hb.storage.iter().find(|u| u.role == fs.role));
                h.raw("<tr><td>")
                    .raw(match fs.role {
                        StorageRole::Jobs => "jobs",
                        StorageRole::Checkouts => "checkouts",
                    })
                    .raw("</td><td>")
                    .node(&fs.path)
                    .raw("</td><td>")
                    .node(&fs.device)
                    .raw("</td><td class=\"nowrap\">")
                    .text(bytes(fs.size_bytes))
                    .raw("</td><td>")
                    .raw(if fs.tmpfs { "tmpfs" } else { "disk" })
                    .raw("</td><td>")
                    .raw(match fs.speed {
                        Some(SpeedClass::Fast) => "fast",
                        Some(SpeedClass::Slow) => "slow",
                        None => "-",
                    })
                    .raw("</td><td class=\"nowrap\">")
                    .text(usage.map_or_else(dash, |u| bytes(u.free_bytes)))
                    .raw("</td><td class=\"nowrap\">")
                    .text(usage.map_or_else(dash, |u| {
                        if u.inodes == 0 {
                            rough_count(u.free_inodes)
                        } else {
                            format!(
                                "{} of {}",
                                rough_count(u.free_inodes),
                                rough_count(u.inodes)
                            )
                        }
                    }))
                    .raw("</td></tr>");
            }
            h.raw("</tbody></table>");
        }
        h.raw("</section>");

        section(&mut h, "Versions");
        kv_node(&mut h, "vk", &inv.versions.vk);
        kv_node(
            &mut h,
            "vk sha256",
            inv.versions.vk_sha256.as_deref().unwrap_or("-"),
        );
        kv_node(
            &mut h,
            "Guest kernel",
            inv.versions.guest_kernel.as_deref().unwrap_or("-"),
        );
        kv_node(&mut h, "Configuration hash", &inv.versions.config_hash);
        end_section(&mut h);

        section(&mut h, "Runner");
        match &inv.runner {
            None => kv(&mut h, "Configuration", "unreadable"),
            Some(r) => {
                kv_node(&mut h, "Configuration", &r.config);
                kv(&mut h, "Concurrent", &count(r.concurrent));
                h.raw("<tr><th>Runners</th><td>");
                for (i, name) in r.runners.iter().enumerate() {
                    if i > 0 {
                        h.raw(", ");
                    }
                    h.node(name);
                }
                h.raw("</td></tr>");
            }
        }
        end_section(&mut h);
    }

    h
}

/// Each setting's effective value and source, plus refused hub entries.
fn settings_section(h: &mut Html, settings: &vk_hub_proto::SettingsReport) {
    use vk_hub_proto::SettingSource;
    h.raw("<section><h2>Settings</h2>");
    if settings.effective.is_empty() {
        h.raw("<p class=\"empty\">none reported</p>");
    } else {
        h.raw("<table class=\"grid\"><thead><tr><th>setting</th><th>value</th>")
            .raw("<th>from</th></tr></thead><tbody>");
        for (key, setting) in &settings.effective {
            h.raw("<tr><td><code>").node(key).raw("</code></td><td>");
            match &setting.value {
                None => h.raw("-"),
                Some(value) => h.node(&setting_text(value)),
            };
            h.raw("</td><td>").raw(match setting.source {
                SettingSource::Local => "its config file",
                SettingSource::Hub => "the hub",
                SettingSource::Detected => "autodetected",
                SettingSource::Default => "default",
                SettingSource::Other => "-",
            });
            h.raw("</td></tr>");
        }
        h.raw("</tbody></table>");
    }
    if !settings.refused.is_empty() {
        h.raw("<h3>Refused</h3><table class=\"kv\"><tbody>");
        for (key, why) in &settings.refused {
            h.raw("<tr><th><code>")
                .node(key)
                .raw("</code></th><td>")
                .node(why)
                .raw("</td></tr>");
        }
        h.raw("</tbody></table>");
    }
    h.raw("<p class=\"sub\"><a href=\"")
        .raw(super::settings::PATH)
        .raw("\">The hub's settings</a></p></section>");
}

/// A setting's value in a cell: a registry by its `repo`, anything else as the hub's settings
/// show it.
fn setting_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(table) => match table.get("repo").and_then(|r| r.as_str()) {
            Some(repo) => repo.to_string(),
            None => value.to_string(),
        },
        other => crate::store::setting_shown(other),
    }
}

/// The release keys the node checks updates against, and where it stands against the hub's
/// target release.
fn updates_section(h: &mut Html, v: &NodeView) {
    use vk_hub_proto::ReleaseKeySource;
    let keys = v.report.as_ref().and_then(|r| r.release_keys.as_ref());
    if keys.is_none() && v.auto_update.is_none() {
        return;
    }
    section(h, "Updates");
    if let Some(note) = &v.auto_update {
        kv(h, "Automatic update", note);
    }
    if let Some(k) = keys {
        if k.keys.is_empty() {
            kv(h, "Release keys", "none");
        } else {
            h.raw("<tr><th>Release keys</th><td>");
            for (i, key) in k.keys.iter().enumerate() {
                if i > 0 {
                    h.raw(", ");
                }
                h.raw("<code>").node(key).raw("</code>");
            }
            h.raw(match k.source {
                Some(ReleaseKeySource::Enrollment) => ", pinned when it joined",
                Some(ReleaseKeySource::Local) => ", from its config file",
                Some(ReleaseKeySource::Other) | None => "",
            })
            .raw("</td></tr>");
        }
        h.raw("<tr><th>Signed releases</th><td>");
        match (k.required, k.keys.is_empty()) {
            (true, _) => h.raw("required"),
            (false, false) => h.raw(
                "<span class=\"badge bad\">not required</span> its config file lets it take \
                 unsigned releases",
            ),
            (false, true) => h.raw("not required: it takes unsigned releases"),
        };
        h.raw("</td></tr>");
    }
    end_section(h);
}

/// Show desired and reported state and recent commands, or a monitoring-only notice.
fn steering(h: &mut Html, d: &NodeDetail, now: u64) {
    let v = &d.view;
    if let Some(version) = v.protocol.filter(|_| v.monitoring_only()) {
        section(h, "Steering");
        kv(
            h,
            "Steering",
            &format!(
                "none. The node speaks fleet protocol version {version}, so the hub can monitor \
                 it but not steer it. Update the node's vk"
            ),
        );
        end_section(h);
        return;
    }

    section(h, "Asked by the hub");
    match &v.desired {
        None => kv(
            h,
            "Desired state",
            "nothing asked: no ceiling, acquisition running",
        ),
        Some(desired) => {
            kv(h, "Generation", &desired.generation.to_string());
            kv(h, "Ceiling", &count(desired.ceiling));
            kv(
                h,
                "Acquisition",
                crate::acquisition_name(desired.acquisition),
            );
        }
    }
    kv(h, "Sync", &crate::node_cells(v, now)[NODE_SYNC]);
    end_section(h);

    section(h, "Reported by the node");
    match &v.report {
        None => kv(h, "Report", "none yet"),
        Some(r) => {
            let or_dash = |s: Option<&str>| s.unwrap_or("-").to_string();
            kv(
                h,
                "Applied generation",
                &r.applied_generation().map_or_else(dash, |g| g.to_string()),
            );
            kv(h, "State", &or_dash(r.state.map(crate::store::state_name)));
            kv(
                h,
                "Acquisition",
                &or_dash(r.acquisition.map(crate::acquisition_name)),
            );
            kv(
                h,
                "Runner",
                &or_dash(r.runner.map(|m| match m {
                    RunnerMode::Managed => "managed",
                    RunnerMode::External => "external",
                    RunnerMode::None => "none: placed jobs only",
                })),
            );
            if let Some(state) = r.runner_state {
                kv(
                    h,
                    "Runner process",
                    match state {
                        RunnerState::Running => "running",
                        RunnerState::Quitting => "quitting: finishing its jobs",
                        RunnerState::Stopped => "stopped",
                    },
                );
            }
            if let Some(c) = r.concurrency {
                kv(
                    h,
                    "Concurrency",
                    &format!(
                        "{}: the least of the estimate {}, the hub's ceiling {} and the local \
                         ceiling {}",
                        count(c.effective),
                        count(c.estimate),
                        count(c.hub_ceiling),
                        count(c.local_ceiling)
                    ),
                );
            }
            if let Some(p) = r.drain {
                // A node with no runner has none to wait for.
                let runner = match (r.runner, p.runner_stopped) {
                    (Some(RunnerMode::None), _) => "",
                    (_, true) => "runner stopped, ",
                    (_, false) => "runner still running, ",
                };
                kv(
                    h,
                    "Drain",
                    &format!(
                        "{runner}admission ledger {}, {} job(s) running",
                        if p.ledger_empty { "empty" } else { "in use" },
                        p.active_jobs
                    ),
                );
            }
            for note in &r.unsupported {
                kv_node(h, "Cannot comply", note);
            }
            if let Some(e) = &r.concurrency_error {
                kv_node(h, "Cannot set its concurrency", e);
            }
            if let Some(u) = &r.update {
                h.raw("<tr><th>Update</th><td>vk ")
                    .node(&u.version)
                    .raw(" (<code>")
                    .node(crate::store::short(&u.sha256))
                    .raw("</code>): ")
                    .raw(crate::store::update_phase_name(u.phase));
                if let Some(message) = &u.message {
                    h.raw(": ").node(message);
                }
                h.raw("</td></tr>");
            }
            if let Some(t) = &r.tools {
                h.raw("<tr><th>Tools build</th><td>")
                    .node(&t.version)
                    .raw(" (<code>")
                    .node(crate::store::short(&t.sha256))
                    .raw("</code>): ")
                    .raw(crate::store::tools_phase_name(t.phase));
                if let Some(message) = &t.message {
                    h.raw(": ").node(message);
                }
                if !t.log.is_empty() {
                    h.raw("<pre>");
                    for line in &t.log {
                        h.node(line).raw("\n");
                    }
                    h.raw("</pre>");
                }
                h.raw("</td></tr>");
            }
        }
    }
    end_section(h);

    commands(h, d, now);
}

/// The node's latest commands and what it made of them.
fn commands(h: &mut Html, d: &NodeDetail, now: u64) {
    h.raw("<section><h2>Commands</h2>");
    if d.commands.is_empty() {
        h.raw("<p class=\"empty\">none</p>");
    } else {
        h.raw("<table class=\"grid\"><thead><tr><th>issued</th><th>command</th>")
            .raw("<th>outcome</th><th>expires</th></tr></thead><tbody>");
        for c in &d.commands {
            h.raw("<tr><td>");
            pages::at(h, c.issued_at)
                .raw("</td><td>")
                .text(crate::store::operation_name(&c.command.op))
                .raw(" <code>")
                .text(&c.command.id)
                .raw("</code></td><td>");
            match &c.outcome {
                None if c.command.expires_at <= now => h.raw("expired, never taken"),
                None => h.raw("not taken yet"),
                Some(Outcome::Accepted) => h.raw("under way"),
                Some(Outcome::Done) => h.raw("done"),
                Some(Outcome::Failed { message }) => h.raw("failed: ").node(message),
                Some(Outcome::Refused { reason }) => h.raw("refused: ").node(reason),
                Some(Outcome::Expired) => h.raw("expired"),
            };
            h.raw("</td><td>");
            pages::at(h, c.command.expires_at).raw("</td></tr>");
        }
        h.raw("</tbody></table>");
    }
    // The node's ID: the router took it as hex.
    h.raw("<p><a href=\"/audit?node=")
        .text(&d.view.id)
        .raw("\">The node's audit log</a> · <a href=\"/jobs?node=")
        .text(&d.view.id)
        .raw("\">Its jobs</a> · <a href=\"/jobs?node=")
        .text(&d.view.id)
        .raw("&amp;events=1\">Its jobs with events</a></p></section>");
}

/// The VMs the node reports running, with what each holds from the last heartbeat. Every
/// cell is the node's but the kind and the figures the hub formats.
fn workloads(h: &mut Html, workloads: Option<&crate::store::Workloads>) {
    h.raw("<section><h2>Workloads</h2>");
    let Some(workloads) = workloads else {
        h.raw("<p class=\"empty\">not reported yet</p></section>");
        return;
    };
    let list = &workloads.listed;
    if list.is_empty() && workloads.omitted == 0 {
        h.raw("<p class=\"empty\">none running</p></section>");
        return;
    }
    h.raw("<table class=\"grid\"><thead><tr>");
    header_cells(h, &crate::workloads::COLUMNS);
    h.raw("</tr></thead><tbody>");
    for w in list {
        let mem = workloads.mem_bytes.get(&w.id).copied();
        let mut cells = crate::workloads::cells(w, mem);
        // Use the page's units. Round changing memory usage to two significant figures
        // so small fluctuations do not update the page.
        cells[VM_RESERVED] = w.mem_reserved_mib.map_or_else(dash, mib);
        cells[VM_IN_USE] = mem.map_or_else(dash, rough_bytes);
        cells[VM_STARTED] = w.started_at.map_or_else(dash, started);
        h.raw("<tr>");
        for (i, (cell, column)) in cells.iter().zip(crate::workloads::COLUMNS).enumerate() {
            open_cell(h, column);
            match i {
                VM_STARTED => match w.started_at {
                    Some(t) => pages::time(h, t, cell),
                    None => h.text(cell),
                },
                // Of the hub's making: the kind's name and the figures.
                VM_KIND | VM_PID..VM_STARTED => h.text(cell),
                VM_ID => h.raw("<code>").node(cell).raw("</code>"),
                // A CI job, leading to its page on GitLab where the node named one fit to be
                // a link.
                VM_FOR if w.kind == WorkloadKind::CiJob => {
                    h.external_link(w.job_url.as_deref(), cell)
                }
                _ => h.node(cell),
            };
            h.raw("</td>");
        }
        h.raw("</tr>");
    }
    h.raw("</tbody></table>");
    if workloads.omitted > 0 {
        h.raw("<p class=\"empty\">and ")
            .text(workloads.omitted)
            .raw(" more running, not listed</p>");
    }
    h.raw("</section>");
}

/// `/updates`' parts, rendered, each swapped in on its own ([`updates_events`]), and what an
/// operator's forms offer.
struct UpdatesParts {
    fleet: Html,
    releases: Html,
    peers: Html,
    nodes: Html,
    tools: Html,
    held: Held,
    /// Where releases are fetched from; `None` with fetching off.
    source: Option<String>,
}

/// Read and render `/updates`' parts.
fn read_updates(hub: &Hub, steer: bool, now: u64) -> Result<UpdatesParts> {
    let held = Held::read(hub)?;
    Ok(UpdatesParts {
        fleet: fleet_part(hub, steer, now)?,
        releases: releases_part(hub, &held.releases),
        peers: peers_part(hub, &held, steer, now)?,
        nodes: nodes_part(hub, &held, steer, now)?,
        tools: tools_part(hub, steer)?,
        held,
        source: hub.fetches.source().map(|s| s.url().to_string()),
    })
}

/// `/updates` shows the [fleet update](`super::fleet_update`), held releases, versions and last
/// updates for the hub, GitLab relays, registries and nodes, and CI tool definitions. All are live.
///
/// The live parts are rendered once for every viewer and once for every operator
/// ([`sse::feed`]), so they carry no session's CSRF token: an operator's page sets it on the
/// element holding the forms, `#flash` and the parts, as a header on every htmx request from
/// inside it (`hx-headers`), which is how the rollouts' buttons, the update forms and the live
/// copies of the rollout form post. Those buttons need htmx; `vk-hub rollout
/// pause|resume|abort|delete` and `vk-hub registries|relays update` do the same without it. An
/// operator's page carries the forms that fetch or upload a release beside the releases,
/// outside the live parts so an update never clears one being filled in, and the one that
/// starts a rollout under the nodes, a part of its own kept while filled in
/// ([`operations::start_rollout`]). A session's end shows pinned to the window
/// ([`LIVE_END_EVENT`]), wherever the page is scrolled to.
fn updates_page(auth: &Auth, parts: &UpdatesParts) -> Html {
    let steer = auth.session.role >= Role::Operator;
    let mut main = Html::new();
    main.raw("<h1>Updates</h1>");
    live_open(&mut main, auth, UPDATES_EVENT);
    swapped(&mut main, FLEET_EVENT, &parts.fleet);
    main.raw("<section><h2>Releases</h2>");
    if steer && let Some(source) = &parts.source {
        operations::fetch_form(&mut main, auth, source);
    }
    swapped(&mut main, UPDATES_EVENT, &parts.releases);
    if steer {
        operations::upload_form(&mut main, auth);
    }
    main.raw("</section>");
    swapped(&mut main, PEERS_EVENT, &parts.peers);
    main.raw("<section><h2>Nodes</h2>");
    swapped(&mut main, NODES_EVENT, &parts.nodes);
    if steer {
        main.raw("<div id=\"")
            .raw(operations::START_ROLLOUT)
            .raw("\" sse-swap=\"")
            .raw(operations::START_ROLLOUT)
            .raw("\">");
        operations::start_rollout(
            &mut main,
            &parts.held.releases,
            &parts.held.views,
            Some(&auth.csrf),
        );
        main.raw("</div>");
    }
    main.raw("<p class=\"sub\"><a href=\"")
        .raw(ROLLOUTS_PATH)
        .raw("\">Rollout history</a></p></section>");
    swapped(&mut main, TOOLS_EVENT, &parts.tools);
    if steer {
        super::tools::upload_form(&mut main, auth);
    }
    main.raw("</div>");
    layout("Updates", UPDATES_PATH, auth, &main)
}

/// Open the element following `/events/<event>`: for an operator, with the session's CSRF
/// token as a header on its htmx requests, and the flash its actions answer in; for anyone,
/// where the stream says the session ended ([`LIVE_END_EVENT`]).
fn live_open(h: &mut Html, auth: &Auth, event: &'static str) {
    h.raw("<div hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(event)
        .raw("\" sse-close=\"close\"");
    let steer = auth.session.role >= Role::Operator;
    if steer {
        // The hub derives the hex token; htmx parses the header's JSON without evaluating it.
        h.raw(" hx-headers=\"{&quot;X-CSRF-Token&quot;:&quot;")
            .text(&auth.csrf)
            .raw("&quot;}\"");
    }
    h.raw("><div id=\"")
        .raw(LIVE_END_EVENT)
        .raw("\" sse-swap=\"")
        .raw(LIVE_END_EVENT)
        .raw("\"></div>");
    if steer {
        h.raw("<div id=\"flash\"></div>");
    }
}

/// `part`, in the element its stream's `event` swaps.
fn swapped(h: &mut Html, event: &'static str, part: &Html) {
    h.raw("<div id=\"")
        .raw(event)
        .raw("\" sse-swap=\"")
        .raw(event)
        .raw("\">")
        .html(part)
        .raw("</div>");
}

/// `/updates/rollouts`: every rollout, newest first, kept live; an operator's with the buttons
/// that steer them ([`updates_page`] says how they post).
fn rollouts_page(auth: &Auth, part: &Html) -> Html {
    let mut main = Html::new();
    main.raw("<h1>Rollouts</h1>");
    live_open(&mut main, auth, ROLLOUTS_EVENT);
    swapped(&mut main, ROLLOUTS_EVENT, part);
    main.raw("</div>");
    layout("Rollouts", ROLLOUTS_PATH, auth, &main)
}

/// The Updates page.
pub(super) const UPDATES_PATH: &str = "/updates";

/// The rollouts' history.
pub(super) const ROLLOUTS_PATH: &str = "/updates/rollouts";

/// The releases event runs first to load the data shared by the peer, node and rollout forms.
const UPDATES_EVENT: &str = "updates";
const FLEET_EVENT: &str = "update-everything";
const PEERS_EVENT: &str = "update-peers";
const NODES_EVENT: &str = "update-nodes";
const TOOLS_EVENT: &str = "update-tools";

/// The event `/updates/rollouts`' stream sends the rollouts as.
const ROLLOUTS_EVENT: &str = "rollouts";

/// The event `/updates`' and `/updates/rollouts`' streams say a session ended in: an element
/// pinned to the window, as their parts span the page.
const LIVE_END_EVENT: &str = "live-end";

/// The stream Updates pages followed before `/updates`, `/events/operations`: one reconnecting
/// to a hub updated since is told to reload.
const OLD_UPDATES_EVENT: &str = "operations";

/// How many releases, newest first, `/updates` lists; [`ALL_RELEASES_PATH`] lists them all.
const RELEASES_SHOWN: usize = 10;

/// The page listing every release the hub holds.
const ALL_RELEASES_PATH: &str = "/updates/releases";

/// A table of `releases`, in the order given.
fn releases_table(h: &mut Html, releases: &[Release]) {
    h.raw("<table class=\"grid\"><thead><tr><th>sha256</th><th>program</th>")
        .raw("<th>version</th><th>size</th><th>signed</th><th>added</th><th>by</th></tr></thead><tbody>");
    for r in releases {
        h.raw("<tr><td><code title=\"")
            .text(&r.sha256)
            .raw("\">")
            .text(crate::store::short(&r.sha256))
            .raw("</code></td><td>")
            .text(r.row.program())
            .raw("</td><td>")
            .text(&r.row.version)
            .raw("</td><td>")
            .text(bytes(r.row.size))
            .raw("</td><td>")
            .raw(if r.row.signature.is_some() {
                "yes"
            } else {
                "no"
            })
            .raw("</td><td>")
            .html(&pages::at_html(r.row.added_at))
            .raw("</td><td>")
            .text(&r.row.added_by)
            .raw("</td></tr>");
    }
    h.raw("</tbody></table>");
}

/// The releases: the fetch under way or last ended, then the newest of `releases`.
fn releases_part(hub: &Hub, releases: &[Release]) -> Html {
    let mut h = Html::new();
    operations::fetch_line(
        &mut h,
        hub.fetches.status().as_ref(),
        hub.fetches.latest().as_ref(),
    );
    if releases.is_empty() {
        h.raw("<p class=\"empty\">none. <code>vk-hub release add</code> copies a vk or ")
            .raw("vk-registry binary into the hub.</p>");
    } else {
        let shown = releases.len().min(RELEASES_SHOWN);
        releases_table(&mut h, releases.get(..shown).unwrap_or_default());
        if releases.len() > shown {
            h.raw("<p><a class=\"button\" href=\"")
                .raw(ALL_RELEASES_PATH)
                .raw("\">Show all ")
                .text(releases.len())
                .raw(" releases</a></p>");
        }
    }
    h
}

/// The hub, its GitLab adapters and its registries, each with its version and updates; with
/// `steer`, the forms that update them.
fn peers_part(hub: &Hub, held: &Held, steer: bool, now: u64) -> Result<Html> {
    let mut h = Html::new();
    for (kind, peers) in [
        (&super::hub::KIND, super::hub::updatables(hub)),
        (&super::relays::KIND, super::relays::updatables(hub)?),
        (
            &super::registries::KIND,
            super::registries::updatables(hub)?,
        ),
    ] {
        super::updates::section(&mut h, kind, &peers, &held.releases, steer, now);
    }
    Ok(h)
}

/// The nodes as the hub, adapters and registries are shown, then the rollouts under way; with
/// `steer`, the buttons that steer them.
fn nodes_part(hub: &Hub, held: &Held, steer: bool, now: u64) -> Result<Html> {
    let rollouts = ops::rollouts(hub)?;
    let mut h = Html::new();
    super::target::part(
        &mut h,
        ops::target_view(hub)?.as_ref(),
        &held.releases,
        steer,
    );
    h.raw("<h3>Versions</h3>");
    node_versions(&mut h, &held.views, &rollouts);
    for r in rollouts.iter().filter(|r| r.row.state.active()) {
        rollout(&mut h, r, &held.views, steer, now);
    }
    Ok(h)
}

fn fleet_part(hub: &Hub, steer: bool, now: u64) -> Result<Html> {
    let view = super::fleet_update::View::read(hub)?;
    let mut h = Html::new();
    super::fleet_update::part(&mut h, &view, steer, now);
    Ok(h)
}

/// Every rollout, newest first; with `steer`, the buttons that steer them.
fn rollouts_part(hub: &Hub, steer: bool, now: u64) -> Result<Html> {
    let rollouts = ops::rollouts(hub)?;
    let views = ops::node_views(hub)?;
    let mut h = Html::new();
    if rollouts.is_empty() {
        h.raw("<p class=\"empty\">none yet. <code>vk-hub rollout create</code> starts one.</p>");
    }
    for r in &rollouts {
        rollout(&mut h, r, &views, steer, now);
    }
    Ok(h)
}

/// The nodes' table: [`super::updates::section`]'s columns but the update form, as a node
/// updates by rollout.
fn node_versions(h: &mut Html, nodes: &[NodeView], rollouts: &[Rollout]) {
    if nodes.is_empty() {
        h.raw("<p class=\"empty\">No node has enrolled yet.</p>");
        return;
    }
    h.raw("<table class=\"grid\"><thead><tr>");
    pages::header_cells(
        h,
        &["NODE", "VERSION", "CONNECTION", "UPDATES", "LAST UPDATE"],
    );
    h.raw("</tr></thead><tbody>");
    for n in nodes {
        h.raw("<tr><td>");
        if vk_hub_proto::valid_id(&n.id) {
            h.raw("<a href=\"/node/")
                .text(&n.id)
                .raw("\">")
                .node(&n.hostname)
                .raw("</a>");
        } else {
            h.node(&n.hostname);
        }
        h.raw("</td><td>");
        match &n.vk {
            Some(v) => h.node(v),
            None => h.raw("-"),
        };
        h.raw("</td><td>").raw(if n.connected {
            "<span class=\"badge ok\">Online</span>"
        } else {
            "<span class=\"badge bad\">Offline</span>"
        });
        h.raw("</td><td>").raw(match n.protocol {
            Some(v) if v < vk_hub_proto::STEERING => "monitored only: no rollout updates it",
            _ => "by rollout",
        });
        h.raw("</td><td>");
        last_rollout(h, n, rollouts);
        h.raw("</td></tr>");
    }
    h.raw(
        "</tbody></table><p class=\"sub\">A rollout updates the nodes chosen, a batch at a \
           time, draining each first.</p>",
    );
}

/// What the newest rollout to reach `node` did to it: one that skipped it does not count, nor
/// one that ended with it still pending. While it updates, the phase the node reports.
fn last_rollout(h: &mut Html, node: &NodeView, rollouts: &[Rollout]) {
    let id = node.id.as_str();
    let found = rollouts.iter().find_map(|r| {
        r.row
            .nodes
            .iter()
            .find(|n| n.id == id && !matches!(n.status, NodeStatus::Skipped { .. }))
            .filter(|n| r.row.state.active() || n.status != NodeStatus::Pending)
            .map(|n| (r, n))
    });
    let Some((r, n)) = found else {
        h.raw("-");
        return;
    };
    h.raw("to ").node(&r.row.version).raw(": ");
    match &n.status {
        NodeStatus::Pending | NodeStatus::Skipped { .. } => h.raw("pending"),
        NodeStatus::Updating { since, .. } => {
            match update_phase(node, &r.row.version) {
                Some(phase) => h.text(phase),
                None => h.raw("under way"),
            };
            h.raw(", issued ").html(&pages::at_html(*since))
        }
        NodeStatus::Succeeded { at } => h.raw("done ").html(&pages::at_html(*at)),
        NodeStatus::Failed { reason, .. } => {
            h.raw("<span class=\"reason\">failed</span>: ").node(reason)
        }
    };
    h.raw(" (rollout <code>")
        .text(crate::rollout::short_id(&r.id))
        .raw("</code>)");
}

/// The phase `node` reports of its update to `version`, with the VMs left while it drains;
/// `None` unless that update is draining, downloading or validating.
fn update_phase(node: &NodeView, version: &str) -> Option<String> {
    use vk_hub_proto::UpdatePhase;
    let phase = node
        .report
        .as_ref()
        .and_then(|r| r.update.as_ref())
        .filter(|u| u.version == version)
        .map(|u| u.phase)
        .filter(|p| {
            matches!(
                p,
                UpdatePhase::Draining | UpdatePhase::Downloading | UpdatePhase::Validating
            )
        })?;
    let name = crate::store::update_phase_name(phase);
    Some(match node.workloads.filter(|w| *w > 0) {
        Some(1) if phase == UpdatePhase::Draining => format!("{name}, 1 VM left"),
        Some(w) if phase == UpdatePhase::Draining => format!("{name}, {w} VMs left"),
        _ => name.to_string(),
    })
}

/// The CI tools definitions held, newest first: each linked to its page, with how many nodes
/// the settings keep on it and have it, and its download for an operator (`steer`).
fn tools_part(hub: &Hub, steer: bool) -> Result<Html> {
    let tools = hub.db.tools_list()?;
    let mut h = Html::new();
    h.raw("<section><h2>CI tools</h2>");
    if tools.is_empty() {
        h.raw("<p class=\"empty\">none. <code>vk-hub tools add</code> packs a build context ")
            .raw("into the hub. The <code>tools</code> setting names the tools nodes are ")
            .raw("kept on.</p>");
    } else {
        let builtin = &crate::tools::builtin().packed.sha256;
        let layers = hub.db.settings_layers()?;
        let nodes = hub.db.nodes()?;
        let outputs = crate::ops::tools_outputs(&nodes);
        let mut kept = std::collections::BTreeMap::<String, usize>::new();
        let mut installed = std::collections::BTreeMap::<String, usize>::new();
        for (id, row) in &nodes {
            let named = crate::deploy::Named::of(layers.merged(id).get(crate::deploy::KEY));
            if let Some(sha) = named.sha256(builtin) {
                *kept.entry(sha.to_string()).or_default() += 1;
            }
            if let Some(t) = row
                .inventory
                .as_ref()
                .and_then(|i| i.versions.tools.as_ref())
            {
                *installed.entry(t.sha256.clone()).or_default() += 1;
            }
        }
        h.raw("<table class=\"grid\"><thead><tr><th>label</th><th>sha256</th>")
            .raw("<th>kept on</th><th>installed on</th><th>files</th><th>size</th>")
            .raw("<th>added</th><th>by</th>");
        if steer {
            h.raw("<th></th>");
        }
        h.raw("</tr></thead><tbody>");
        for t in &tools {
            h.raw("<tr><td><a href=\"")
                .text(super::tools::detail_path(&t.sha256))
                .raw("\">")
                .text(&t.row.version)
                .raw("</a>");
            if t.sha256 == *builtin {
                h.raw(" <span class=\"sub\">built in</span>");
            }
            h.raw("</td><td><code title=\"")
                .text(&t.sha256)
                .raw("\">")
                .text(crate::store::short(&t.sha256))
                .raw("</code></td><td>")
                .text(kept.get(&t.sha256).copied().unwrap_or(0))
                .raw("</td><td>")
                .text(installed.get(&t.sha256).copied().unwrap_or(0));
            if outputs.get(&t.sha256).is_some_and(|o| o.outputs.len() > 1) {
                h.raw(" <span class=\"badge bad\">files differ</span>");
            }
            h.raw("</td><td>")
                .text(t.row.files)
                .raw("</td><td>")
                .text(bytes(t.row.size))
                .raw("</td><td>")
                .html(&pages::at_html(t.row.added_at))
                .raw("</td><td>")
                .text(&t.row.added_by)
                .raw("</td>");
            if steer {
                h.raw("<td class=\"actions\"><a href=\"")
                    .text(super::tools::download_path(&t.sha256))
                    .raw("\" download>Download</a></td>");
            }
            h.raw("</tr>");
        }
        h.raw("</tbody></table>");
    }
    h.raw("</section>");
    Ok(h)
}

/// One rollout: what it updates to and how, its state, and each node by wave.
fn rollout(h: &mut Html, r: &Rollout, views: &[NodeView], steer: bool, now: u64) {
    let row = &r.row;
    h.raw("<div class=\"rollout\"><h3><code>")
        .text(crate::rollout::short_id(&r.id))
        .raw("</code> vk ")
        .text(&row.version)
        .raw(" <span class=\"state ")
        .raw(row.state.name())
        .raw("\">")
        .raw(row.state.name())
        .raw("</span></h3><p class=\"sub\">");
    let counts: Vec<String> = r
        .counts()
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| format!("{n} {name}"))
        .collect();
    h.text(counts.join(", "));
    if let Some(wave) = r.wave().filter(|_| row.state.active()) {
        h.raw(" · wave ").text(wave);
    }
    h.raw(" · release <code>")
        .text(crate::store::short(&row.release))
        .raw("</code> · batches of ")
        .text(row.batch)
        .raw(if row.canary_per_profile {
            " after a canary per profile"
        } else {
            ""
        })
        .raw(" · ")
        .text(row.failures)
        .raw(" of at most ")
        .text(row.max_failures)
        .raw(" failure(s) · started ")
        .html(&pages::at_html(row.created_at))
        .raw(" by ")
        .text(&row.created_by)
        .raw("</p>");
    if let RolloutState::Paused { reason } | RolloutState::Aborted { reason } = &row.state {
        // A failure's reason quotes what a node said.
        h.raw("<p class=\"reason\">").node(reason).raw("</p>");
    }
    let ops: &[(&str, &str)] = match row.state {
        RolloutState::Running => &[("pause", "Pause"), ("abort", "Abort")],
        RolloutState::Paused { .. } => &[("resume", "Resume"), ("abort", "Abort")],
        _ if row.undeletable(DeleteRule::UpdatedNoNode).is_none() => &[("delete", "Delete")],
        _ => &[],
    };
    if steer && !ops.is_empty() {
        h.raw("<div class=\"actions\">");
        let path = format!("/rollout/{}/action", r.id);
        for (op, label) in ops {
            // The ID is one the hub issued, and the router takes only hex for one. No CSRF
            // field: the page around the fragment sets the token as a header.
            h.raw("<form method=\"post\" action=\"")
                .text(&path)
                .raw("\" hx-post=\"")
                .text(&path)
                .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
                .raw(op)
                .raw("\"><button>")
                .raw(label)
                .raw("</button></form>");
        }
        h.raw("</div>");
    }
    h.raw("<table class=\"grid\"><thead><tr><th>wave</th><th>node</th><th>status</th>")
        .raw("<th>profile</th></tr></thead><tbody>");
    for n in r.by_wave() {
        h.raw("<tr class=\"")
            .raw(n.status.name())
            .raw("\"><td>")
            .text(n.wave)
            .raw("</td><td>");
        if vk_hub_proto::valid_id(&n.id) {
            h.raw("<a href=\"/node/")
                .text(&n.id)
                .raw("\">")
                .node(&n.hostname)
                .raw("</a>");
        } else {
            h.node(&n.hostname);
        }
        h.raw("</td><td>");
        match &n.status {
            NodeStatus::Pending => {
                h.raw("pending");
            }
            NodeStatus::Skipped { reason } => {
                h.raw("skipped: ").node(reason);
            }
            NodeStatus::Updating { command, since, .. } => {
                h.raw("updating");
                if let Some(phase) = views
                    .iter()
                    .find(|v| v.id == n.id)
                    .and_then(|v| update_phase(v, &row.version))
                {
                    h.raw(": ").text(phase);
                }
                h.raw(", issued ")
                    .html(&time_ago_html(now, *since))
                    .raw(" (command <code>")
                    .text(command)
                    .raw("</code>)");
            }
            NodeStatus::Succeeded { at } => {
                h.raw("succeeded ").html(&pages::at_html(*at));
            }
            NodeStatus::Failed { reason, .. } => {
                h.raw("failed: ").node(reason);
            }
        }
        h.raw("</td><td>").node(&n.profile).raw("</td></tr>");
    }
    h.raw("</tbody></table></div>");
}

#[cfg(test)]
mod tests {
    use vk_hub_proto::{Concurrency, DesiredState, NodeState, PlacedIntake, Report};

    use super::*;

    fn view(state: NodeState, runner: RunnerMode, desired: Option<DesiredState>) -> NodeView {
        NodeView {
            desired,
            report: Some(Report {
                state: Some(state),
                runner: Some(runner),
                ..Report::default()
            }),
            ..NodeView::default()
        }
    }

    /// A node's page offers, from each state, the actions that apply there: no drain of a
    /// node draining, no release of one not quarantined, no reset when the runner is external.
    /// With no state reported yet, every state action is offered.
    #[test]
    fn the_steering_panel_offers_what_applies_to_the_node_s_state() {
        use NodeState::*;
        use RunnerMode::{External, Managed};
        let ops = |v: &NodeView| Panel::of(v).ops();
        assert_eq!(
            ops(&NodeView::default()),
            [
                "ceiling",
                "stop",
                "drain",
                "undrain",
                "quarantine",
                "release",
                "reset",
                "remove"
            ]
        );
        for (state, want) in [
            (
                Ready,
                &["ceiling", "stop", "drain", "quarantine", "reset", "remove"][..],
            ),
            (
                Draining,
                &[
                    "ceiling",
                    "stop",
                    "undrain",
                    "quarantine",
                    "reset",
                    "remove",
                ],
            ),
            (
                Drained,
                &[
                    "ceiling",
                    "stop",
                    "undrain",
                    "quarantine",
                    "reset",
                    "remove",
                ],
            ),
            (
                Maintenance,
                &["ceiling", "stop", "drain", "quarantine", "remove"],
            ),
            (
                Validating,
                &["ceiling", "stop", "drain", "quarantine", "remove"],
            ),
            (Quarantined, &["ceiling", "stop", "release", "remove"]),
        ] {
            assert_eq!(ops(&view(state, Managed, None)), want, "{state:?}");
        }
        // During maintenance a drain keeps the node drained afterwards, and says so.
        assert_eq!(
            Panel::of(&view(Maintenance, Managed, None)).maintenance_acts[0].label,
            "Stay drained"
        );
        assert_eq!(
            ops(&view(Ready, External, None)),
            ["ceiling", "stop", "drain", "quarantine", "remove"]
        );
        assert_eq!(
            ops(&view(Ready, RunnerMode::None, None)),
            ["ceiling", "stop", "drain", "quarantine", "reset", "remove"]
        );
        let mut unreported = view(Ready, External, None);
        if let Some(r) = unreported.report.as_mut() {
            r.state = None;
        }
        assert_eq!(
            ops(&unreported),
            [
                "ceiling",
                "stop",
                "drain",
                "undrain",
                "quarantine",
                "release",
                "remove"
            ]
        );

        let paused = DesiredState {
            generation: 2,
            ceiling: Some(3),
            acquisition: Acquisition::Stop,
            egress: None,
            settings: Default::default(),
        };
        assert_eq!(
            ops(&view(Ready, Managed, Some(paused.clone()))),
            [
                "ceiling",
                "resume",
                "lift-ceiling",
                "drain",
                "quarantine",
                "reset",
                "remove"
            ]
        );
        assert_eq!(
            ops(&view(Ready, External, Some(paused.clone()))),
            [
                "ceiling",
                "resume",
                "lift-ceiling",
                "drain",
                "quarantine",
                "remove"
            ]
        );
    }

    /// A node's page shows each setting's value and source, the hub's it refused, and the
    /// release keys it checks, flagging a node with keys that does not require signatures.
    #[test]
    fn a_nodes_settings_and_release_keys_are_shown() {
        use vk_hub_proto::{ReleaseKeySource, ReleaseKeys, Setting, SettingSource, SettingsReport};
        let settings = SettingsReport {
            effective: [
                (
                    "executor.vm.max_cpus",
                    Some(serde_json::json!(16)),
                    SettingSource::Detected,
                ),
                (
                    "executor.schedule.disk_admission",
                    Some(serde_json::json!(true)),
                    SettingSource::Default,
                ),
                (
                    "executor.vm.cpus",
                    Some(serde_json::json!(4)),
                    SettingSource::Hub,
                ),
                (
                    "registry",
                    Some(serde_json::json!({"repo": "reg.example"})),
                    SettingSource::Local,
                ),
                ("executor.vm.max_mem", None, SettingSource::Default),
            ]
            .into_iter()
            .map(|(k, value, source)| (k.to_string(), Setting { value, source }))
            .collect(),
            refused: [("state_dir".to_string(), "not <allowed>".to_string())].into(),
        };
        let mut h = Html::new();
        settings_section(&mut h, &settings);
        let text = h.into_string();
        for want in [
            "<code>executor.vm.max_cpus</code></td><td>16</td><td>autodetected",
            "<code>executor.schedule.disk_admission</code></td><td>true</td><td>default<",
            "<code>executor.vm.cpus</code></td><td>4</td><td>the hub",
            "<code>registry</code></td><td>reg.example</td><td>its config file",
            "<code>executor.vm.max_mem</code></td><td>-</td>",
            "<code>state_dir</code></th><td>not &lt;allowed&gt;",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        let mut v = view(NodeState::Ready, RunnerMode::Managed, None);
        let keys = |required, keys: &[&str]| ReleaseKeys {
            keys: keys.iter().map(|k| k.to_string()).collect(),
            source: (!keys.is_empty()).then_some(ReleaseKeySource::Local),
            required,
        };
        let shown = |v: &NodeView| {
            let mut h = Html::new();
            updates_section(&mut h, v);
            h.into_string()
        };
        assert_eq!(shown(&v), "");
        v.auto_update = Some("behind the target vk 1.2.3".into());
        if let Some(r) = v.report.as_mut() {
            r.release_keys = Some(keys(false, &["k1"]));
        }
        let text = shown(&v);
        assert!(text.contains("behind the target vk 1.2.3"), "{text}");
        assert!(
            text.contains("<code>k1</code>, from its config file"),
            "{text}"
        );
        assert!(text.contains("badge bad\">not required"), "{text}");
        if let Some(r) = v.report.as_mut() {
            r.release_keys = Some(keys(true, &["k1"]));
        }
        assert!(shown(&v).contains("<td>required</td>"));
    }

    /// Each control says where the node stands in words.
    #[test]
    fn the_steering_panel_says_where_the_node_stands() {
        let paused = DesiredState {
            generation: 2,
            ceiling: Some(3),
            acquisition: Acquisition::Stop,
            egress: None,
            settings: Default::default(),
        };
        let mut v = view(NodeState::Ready, RunnerMode::Managed, Some(paused));
        let p = Panel::of(&v);
        assert_eq!(p.intake, "Not taking new jobs: intake paused");
        assert_eq!(p.limit, "Max concurrent jobs: 3");
        // Only a node that takes placed jobs, from a hub that places them, says how many it
        // holds.
        assert_eq!(p.placed, None);
        v.protocol = Some(vk_hub_proto::JOBS);
        assert_eq!(Panel::of(&v).placed, None);
        v.placed = Some(2);
        assert_eq!(
            Panel::of(&v).placed.as_deref(),
            Some("Placed by the hub: 2 of 3")
        );
        assert_eq!(p.maintenance, "In service");
        assert_eq!(p.note, None);
        v.desired = None;
        if let Some(r) = v.report.as_mut() {
            r.state = Some(NodeState::Drained);
            r.runner = Some(RunnerMode::External);
            r.concurrency = Some(Concurrency {
                effective: Some(2),
                ..Concurrency::default()
            });
        }
        let p = Panel::of(&v);
        assert_eq!(
            p.intake,
            "Not taking the hub's jobs while drained. The external runner may still take jobs"
        );
        assert_eq!(
            p.limit,
            "Max concurrent jobs: no limit from the hub (running at most 2 now)"
        );
        assert_eq!(p.placed.as_deref(), Some("Placed by the hub: 2"));
        assert_eq!(
            p.maintenance,
            "Drained: none of the hub's jobs running here"
        );
        assert_eq!(
            p.note,
            Some(
                "This node's runner is external. Pausing intake, draining and quarantining do \
                 not stop the runner, and it may still take jobs. Resets are refused."
            )
        );
        assert_eq!(p.own_runner, None);
        v.desired = Some(DesiredState {
            generation: 3,
            ceiling: None,
            acquisition: Acquisition::Stop,
            egress: None,
            settings: Default::default(),
        });
        assert_eq!(
            Panel::of(&v).intake,
            "Not taking the hub's jobs: intake paused. The external runner may still take jobs"
        );
        // A node that says it runs no gitlab-runner of its own runs only the hub's jobs.
        if let Some(r) = v.report.as_mut() {
            r.placed = Some(PlacedIntake::default());
        }
        let p = Panel::of(&v);
        assert_eq!(p.intake, "Not taking new jobs: intake paused");
        assert_eq!(
            p.note,
            Some(
                "This node sets [node] runner = \"external\", so resets are refused. A host \
                 with no runner should say so with runner = \"none\"."
            )
        );
        // One that runs none says so, and is steered like a managed one.
        if let Some(r) = v.report.as_mut() {
            r.runner = Some(RunnerMode::None);
        }
        let p = Panel::of(&v);
        assert_eq!(p.intake, "Not taking new jobs: intake paused");
        assert_eq!(p.note, None);
        assert_eq!(p.maintenance, "Drained: no jobs running, none taken");
        if let Some(r) = v.report.as_mut() {
            r.runner = Some(RunnerMode::External);
        }
        assert_eq!(p.placed.as_deref(), Some("Placed by the hub: 2"));
        // Its own limit caps them too, the smaller of the two binding.
        if let Some(r) = v.report.as_mut() {
            r.placed = Some(PlacedIntake {
                limit: Some(2),
                ..PlacedIntake::default()
            });
        }
        assert_eq!(
            Panel::of(&v).placed.as_deref(),
            Some("Placed by the hub: 2 of 2 (the node's own limit)")
        );
        v.desired = Some(DesiredState {
            generation: 4,
            ceiling: Some(2),
            acquisition: Acquisition::Stop,
            egress: None,
            settings: Default::default(),
        });
        assert_eq!(
            Panel::of(&v).placed.as_deref(),
            Some("Placed by the hub: 2 of 2")
        );
        // One that runs its own takes none of them, and says why.
        if let Some(r) = v.report.as_mut() {
            r.placed = Some(PlacedIntake {
                runner: Some("gitlab-runner.service runs the vk custom executor".into()),
                ..PlacedIntake::default()
            });
        }
        let p = Panel::of(&v);
        assert_eq!(p.placed, None);
        assert_eq!(
            p.own_runner.as_deref(),
            Some(
                "Takes none of the hub's jobs. This host runs its own gitlab-runner with the vk \
                 executor (gitlab-runner.service runs the vk custom executor)"
            )
        );
        assert_eq!(
            p.intake,
            "Intake paused, but the external runner may still take jobs"
        );
        v.desired = None;
        assert_eq!(
            Panel::of(&v).intake,
            "Intake stopped while drained, but the external runner may still take jobs"
        );
        // A hub that places no jobs says nothing of them.
        v.placed = None;
        assert_eq!(Panel::of(&v).own_runner, None);
    }
}
