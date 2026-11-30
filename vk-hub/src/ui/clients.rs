//! `/keys`, `/gitlab` and `/gitlab/<name>`, for viewers and operators alike: the API keys the
//! client API takes and the client instances using each — the host, program and runners an
//! instance's hello named, when it was last heard from and what it holds; the GitLab servers and
//! relays; a server's projects and runners. All three post to `/clients`. The keys', servers',
//! relays' and waiting runners' fragments are rendered once for all open viewers' pages and
//! once for all operators' ([`sse::feed`]), on what [`Hub::clients_changed`] notes; a server's page
//! renders its own on a stream per connection, on that and on what
//! [`Hub::arbitration_changed`] notes. Each also renders once a heartbeat interval while open,
//! which moves the ages, what the instances hold and the relays' load.
//!
//! Operators create, revoke and remove keys on `/keys` as `vk-hub keys create` and `vk-hub keys
//! revoke` do, as their session's principal. A key is created by a plain form outside the
//! fragment, whose answer is a page of its own showing the key this once: it is never in a
//! fragment, a log or the audit log. The operator's fragment carries a revoke button on each
//! working key, and a remove button on the newest of those that no longer work under a name no
//! working key holds, removing them all; as on `/updates`, it posts with the CSRF token the
//! page sets through `hx-headers`, and asks first ([`actions::ask_first`]). The store acts only
//! on the keys the operator confirmed ([`crate::store::Db::revoke_api_keys_as_seen`]).
//!
//! `/gitlab` lists, under *Pending*, the GitLab servers relays report that no instance has;
//! under *Rejected*, those an operator rejected; then the servers the hub has, each linking to
//! its page. Operators approve, reject and forget the first two, as `vk-hub gitlabs
//! approve|reject|forget` do, one at a time and a server under the name its approval gives it;
//! add servers, as `vk-hub gitlabs add` does, by a plain form outside the fragment; and remove
//! one no relay is bound to, as `vk-hub gitlabs remove` does, by a button that asks first.
//!
//! A server's page lists, under *Pending*, its projects whose jobs the approval gate refused;
//! under *Rejected*, those an operator rejected; under *Approved projects*, those whose jobs
//! run; then the runners of the relays bound to it. Operators approve, reject and forget its
//! projects there together, by ticking them, as `vk-hub gitlabs projects approve|reject|forget`
//! do. Projects link to their pages ([`super::projects`]), whose buttons post here. Rejecting
//! or forgetting an approved project requires confirmation ([`actions::ask_first`]): its next
//! jobs are refused. Each server's form and each project's box is `hx-preserve`d under an ID of
//! what it decides on, so the fragment's updates leave one being filled in alone.
//!
//! Below its servers, `/gitlab` lists the relays enrolled — their reach, server, what they
//! report of it — then the runners of those bound to no server the hub has, which no server's
//! page shows; each part is a fragment of its own on the page's one stream. Operators add a
//! relay by a plain form between the two, and remove one, as `vk-hub relays remove` does, by a
//! button that asks first. `/relays` redirects there.
//!
//! Each runner shows its lane's weight and class, and how the hub schedules it: its
//! requests waiting, offered and held, its jobs, its demand and backoff, and why it waits.
//! Each API key shows the principal ID its lane names it by.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};

use super::fleet::{self, FleetSite};
use super::html::Html;
use super::pages::{self, csrf_field};
use super::sse;
use super::{Auth, Body, Ui, actions, blocking, field, page};
use crate::clients::{InstanceView, KeyView};
use crate::relays::{RelayView, RunnerOrigin};
use crate::server::Hub;
use crate::store::{
    ANY_POOL, CLIENT_ACTIVE_SECS, Decision, GitlabRefused, GitlabRow, KeyOp, KeyPolicy, KeyRefused,
    KeyRow, KeysChanged, PendingGitlab, ProjectRef, ProjectRow, ProjectState, ProjectView,
    RejectedGitlab, RelayCommandRow, Role,
};
use vk_hub_proto::gitlab::{ALLOW_RUNNERS, Operation, RunnerState, ServerState, ServerStatus};

/// The GitLab and API keys forms' POST endpoint. Before navigation sections, it served
/// Connections' two tabs; GET requests now redirect to the corresponding page.
pub(super) const PATH: &str = "/clients";

/// The GitLab servers' page; each server's is under it, `/gitlab/<name>`, with its projects
/// and runners.
pub(super) const GITLAB_PATH: &str = "/gitlab";

/// The former relays' page; redirects to [`GITLAB_PATH`]'s [`ADAPTERS_ID`] part.
pub(super) const RELAYS_PATH: &str = "/relays";

/// The ID of `/gitlab`'s relays part.
pub(super) const ADAPTERS_ID: &str = "adapters";

/// The API keys page: the keys and their instances.
pub(super) const KEYS_PATH: &str = "/keys";

/// The event its fragment is swapped in on, and its stream's name under `/events/`.
pub(super) const EVENT: &str = "clients";

/// Key lifetimes the form offers, in days. The first is the default, matching
/// `vk-hub keys create`; the CLI takes any lifetime up to [`crate::store::MAX_KEY_TTL`].
const KEY_TTLS: [u64; 4] = [90, 7, 30, 365];

/// The event the GitLab servers' fragment is swapped in on, and its stream's name under
/// `/events/`. The keys' and GitLab's streams carry both pages' fragments, rendered once for
/// all of them.
pub(super) const GITLAB_EVENT: &str = "gitlab";

/// The event `/gitlab`'s relays fragment is swapped in on.
const RELAYS_EVENT: &str = "relays";

/// The event `/gitlab`'s fragment of runners waiting for their server is swapped in on.
const WAITING_EVENT: &str = "gitlab-waiting";

/// The event a server's fragment is swapped in on; its stream is `/events/gitlab/<name>`, of
/// its page alone.
pub(super) const SERVER_EVENT: &str = "gitlab-server";

/// The page of GitLab server `name`.
pub(super) fn server_path(name: &str) -> String {
    format!("{GITLAB_PATH}/{name}")
}

/// The GitLab server a page at `path` is of, by name.
pub(super) fn server_target(path: &str) -> Option<&str> {
    path.strip_prefix(GITLAB_PATH)?
        .strip_prefix('/')
        .filter(|name| crate::store::valid_gitlab_name(name))
}

/// The GitLab server `/events/<event>` follows, `gitlab/<name>`, if it is one.
pub(super) fn server_event(event: &str) -> Option<&str> {
    event
        .strip_prefix("gitlab/")
        .filter(|name| crate::store::valid_gitlab_name(name))
}

/// A page of these: the API keys, the GitLab servers and relays, or one server.
#[derive(Clone, Copy)]
pub(super) enum Page<'a> {
    Keys,
    Servers,
    Server(&'a str),
}

/// What a GitLab page shows: the GitLab servers, and what [`Shown::read`] reads for the page.
struct Shown {
    gitlabs: Vec<(String, GitlabRow)>,
    /// The servers pending and rejected: the servers' page's alone.
    pending: Vec<PendingGitlab>,
    rejected: Vec<(String, RejectedGitlab)>,
    /// Every project decided or pending for the servers' page; the server's for its page.
    projects: Vec<ProjectView>,
    relays: Vec<RelayView>,
    /// The commands the hub issued each relay, by relay ID, where runners show.
    commands: HashMap<String, Vec<RelayCommandRow>>,
    /// The capacity policy, or why this hub cannot read it; the default where no runner shows.
    policy: Result<crate::policy::Policy>,
    /// What each mapped runner's requests and jobs are doing, by GitLab instance and runner ID.
    /// Read under the dispatch lock in O(tickets + jobs), with up to 8192 tickets kept, on
    /// every render of a server's page, its live updates included; empty for the other pages.
    arbitration: HashMap<(String, u64), crate::jobs::ArbitrationView>,
    /// Enrolled nodes for naming allowed targets wherever runners appear.
    nodes: Vec<super::lanes::KnownNode>,
}

/// The GitLab part [`Shown::read`] reads for: `/gitlab`'s servers, a server's page, or
/// `/gitlab`'s relays and the runners waiting for their server.
#[derive(Clone, Copy)]
enum For<'a> {
    Servers,
    Server(&'a str),
    Relays,
}

impl Shown {
    /// Reads what page `page` shows: call off the runtime.
    fn read(hub: &Hub, page: For<'_>) -> Result<Self> {
        let servers = matches!(page, For::Servers);
        let server = match page {
            For::Server(name) => Some(name),
            For::Servers | For::Relays => None,
        };
        let runners = !servers;
        let relays = crate::relays::views(hub)?;
        Ok(Shown {
            gitlabs: hub.db.gitlabs()?,
            pending: if servers {
                hub.db.pending_gitlabs()?
            } else {
                Vec::new()
            },
            rejected: if servers {
                hub.db.rejected_gitlabs()?
            } else {
                Vec::new()
            },
            projects: match server {
                Some(name) => hub.db.gitlab_projects(Some(name))?,
                None if servers => hub.db.gitlab_projects(None)?,
                None => Vec::new(),
            },
            commands: if runners {
                (relays.iter())
                    .map(|r| Ok((r.id.clone(), hub.db.relay_commands(&r.id)?)))
                    .collect::<Result<_>>()?
            } else {
                HashMap::new()
            },
            relays,
            policy: if runners {
                hub.db.capacity_policy()
            } else {
                Ok(crate::policy::Policy::default())
            },
            arbitration: if server.is_some() {
                crate::jobs::arbitration_snapshot(hub)?
            } else {
                HashMap::new()
            },
            nodes: if runners {
                super::lanes::known_nodes(hub)?
            } else {
                Vec::new()
            },
        })
    }

    /// The commands the hub issued relay `id`.
    fn commands(&self, id: &str) -> &[RelayCommandRow] {
        self.commands.get(id).map_or(&[], Vec::as_slice)
    }

    /// Runner `runner_id` of relay `r` as the hub schedules it: by its approved server's name
    /// and its GitLab ID, and the lane mapping it, if any.
    fn lane_of(
        &self,
        r: &RelayView,
        runner_id: Option<u64>,
    ) -> (Option<(String, u64)>, Option<&crate::policy::Lane>) {
        let key = (r.server.as_ref())
            .and_then(|s| s.name.clone())
            .zip(runner_id);
        let lane = (key.as_ref().zip(self.policy.as_ref().ok()))
            .and_then(|((gitlab, id), policy)| policy.runner(gitlab, *id));
        (key, lane)
    }

    /// The URL adding a lane for runner `runner_id` of relay `r`, if the hub can establish
    /// that it has no lane.
    fn unmapped(&self, r: &RelayView, runner_id: Option<u64>) -> Option<String> {
        let (key, lane) = self.lane_of(r, runner_id);
        let (gitlab, id) = key.filter(|_| lane.is_none() && self.policy.is_ok())?;
        Some(super::lanes::edit_href(&crate::policy::LaneId::Runner {
            gitlab,
            id,
        }))
    }

    /// The URL of GitLab server `name`, if the hub has it.
    fn url(&self, name: &str) -> Option<&str> {
        (self.gitlabs.iter())
            .find(|(n, _)| n == name)
            .map(|(_, row)| row.url.as_str())
    }
}

/// Map Connections' address from before navigation sections, `/clients[?tab=other]`,
/// to API keys for `tab=other`, otherwise GitLab.
pub(super) fn moved(query: Option<&str>) -> &'static str {
    let form = super::decode_form(query.unwrap_or("").as_bytes());
    if field(&form, "tab") == Some("other") {
        KEYS_PATH
    } else {
        GITLAB_PATH
    }
}

/// `GET /keys`: the API keys and their instances; `GET /gitlab`: the GitLab servers the hub
/// takes jobs from, those waiting for approval or rejected, then the relays; `GET
/// /gitlab/<name>`: a server's projects and runners. Each page is live, on a stream of its own.
/// A server the hub has not is answered 404.
pub(super) async fn get(at: Page<'_>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let read = |page: For<'_>| {
        let hub = ui.hub.clone();
        let server = match page {
            For::Server(name) => Some(name.to_string()),
            For::Servers | For::Relays => None,
        };
        let servers = matches!(page, For::Servers);
        blocking(move || {
            let page = match &server {
                Some(name) => For::Server(name),
                None if servers => For::Servers,
                None => For::Relays,
            };
            Shown::read(&hub, page)
        })
    };
    let now = crate::now_secs();
    let steer = auth.session.role >= Role::Operator;
    let mut sub = None;
    // The page's title and tab, its stream, and its parts.
    let (title, here, event, parts): (String, String, String, Vec<Part>) = match at {
        Page::Keys => {
            let hub = ui.hub.clone();
            let views = blocking(move || crate::clients::views(&hub)).await?;
            (
                "API keys".to_string(),
                KEYS_PATH.to_string(),
                EVENT.to_string(),
                vec![(
                    "clients",
                    EVENT,
                    fragment(&views, now, steer),
                    Some(create_form as fn(&mut Html, &Auth)),
                )],
            )
        }
        Page::Servers => {
            let relays = read(For::Relays).await?;
            (
                "GitLab".to_string(),
                GITLAB_PATH.to_string(),
                GITLAB_EVENT.to_string(),
                vec![
                    (
                        "gitlab-servers",
                        GITLAB_EVENT,
                        servers_fragment(&read(For::Servers).await?, steer),
                        Some(add_server_form as fn(&mut Html, &Auth)),
                    ),
                    (
                        ADAPTERS_ID,
                        RELAYS_EVENT,
                        relays_fragment(&relays, now, steer),
                        Some(add_relay_form as fn(&mut Html, &Auth)),
                    ),
                    (
                        "gitlab-waiting",
                        WAITING_EVENT,
                        waiting_fragment(&relays, now, steer),
                        None,
                    ),
                ],
            )
        }
        Page::Server(name) => {
            let shown = read(For::Server(name)).await?;
            let Some(fragment) = server_fragment(&shown, name, now, steer) else {
                return Ok(super::message(
                    StatusCode::NOT_FOUND,
                    "There is no such GitLab server.",
                ));
            };
            sub = shown.url(name).map(str::to_string);
            (
                name.to_string(),
                server_path(name),
                format!("gitlab/{name}"),
                vec![("gitlab-server", SERVER_EVENT, fragment, None)],
            )
        }
    };
    let mut main = Html::new();
    main.raw("<h1>").text(&title).raw("</h1>");
    if let Some(url) = sub {
        main.raw("<p class=\"sub\">").text(url).raw("</p>");
    }
    if steer {
        // The hub derives the hex token; htmx parses the header's JSON without evaluating it.
        main.raw("<div hx-headers=\"{&quot;X-CSRF-Token&quot;:&quot;")
            .text(&auth.csrf)
            .raw("&quot;}\"><div id=\"flash\"></div>");
    }
    // One stream for the page, each part swapped in on its own event.
    let one = parts.len() == 1;
    if !one {
        main.raw("<div hx-ext=\"sse\" sse-connect=\"/events/")
            .text(&event)
            .raw("\" sse-close=\"close\">");
    }
    for (id, swap, fragment, form) in &parts {
        main.raw("<div id=\"").raw(id).raw("\"");
        if one {
            main.raw(" hx-ext=\"sse\" sse-connect=\"/events/")
                .text(&event)
                .raw("\"");
        }
        main.raw(" sse-swap=\"").text(swap).raw("\"");
        if one {
            main.raw(" sse-close=\"close\"");
        }
        main.raw(">").html(fragment).raw("</div>");
        if steer && let Some(form) = form {
            form(&mut main, auth);
        }
    }
    if !one {
        main.raw("</div>");
    }
    if steer {
        main.raw("</div>");
    }
    Ok(page(fleet::layout(&title, &here, auth, &main)))
}

/// A part of a page: its ID, the event it is swapped in on, its fragment, and the form an
/// operator gets after it.
type Part = (
    &'static str,
    &'static str,
    Html,
    Option<fn(&mut Html, &Auth)>,
);

/// The GitLab servers' page: those waiting for approval and rejected, then those the hub takes
/// jobs from, each linking to its page. With `steer`, a server no relay is bound to carries the
/// button that removes it.
fn servers_fragment(shown: &Shown, steer: bool) -> Html {
    let mut h = Html::new();
    pending_section(&mut h, shown, None, steer);
    h.raw("<section><h2>GitLab servers</h2>");
    if shown.gitlabs.is_empty() {
        if steer {
            h.raw("<p class=\"empty\">None yet. Add one below or with <code>vk-hub gitlabs ")
                .raw("add &lt;name&gt; &lt;url&gt;</code>, or approve a server that a relay ")
                .raw("reports.</p>");
        } else {
            h.raw("<p class=\"empty\">None yet. An operator adds one with <code>vk-hub gitlabs ")
                .raw("add &lt;name&gt; &lt;url&gt;</code>, or approves a server that a relay ")
                .raw("reports with <code>vk-hub gitlabs approve</code>.</p>");
        }
    } else {
        h.raw("<table class=\"grid\"><thead><tr><th>server</th><th>URL</th>")
            .raw("<th class=\"num\">relays</th><th class=\"num\">projects approved</th>")
            .raw("<th class=\"num\">projects pending</th>");
        if steer {
            h.raw("<th>change</th>");
        }
        h.raw("</tr></thead><tbody>");
        for (name, row) in &shown.gitlabs {
            let count = |state| {
                (shown.projects.iter())
                    .filter(|p| p.gitlab == *name && p.row.state == state)
                    .count()
            };
            h.raw("<tr><td><a href=\"")
                .text(server_path(name))
                .raw("\"><strong>")
                .text(name)
                .raw("</strong></a></td><td>")
                .text(&row.url)
                .raw("</td><td class=\"num\">")
                .text(
                    (shown.relays.iter())
                        .filter(|r| r.row.server_url.as_deref() == Some(row.url.as_str()))
                        .count(),
                )
                .raw("</td><td class=\"num\">")
                .text(count(ProjectState::Approved))
                .raw("</td><td class=\"num\">")
                .text(count(ProjectState::Pending))
                .raw("</td>");
            if steer {
                h.raw("<td class=\"actions\">");
                if !bound(&shown.relays, &row.url) {
                    remove_server_button(&mut h, name);
                }
                h.raw("</td>");
            }
            h.raw("</tr>");
        }
        h.raw("</tbody></table>");
    }
    h.raw("</section>");
    h
}

/// Server `name`'s page: its projects waiting for approval, rejected and approved, then the
/// relays bound to it, each with its runners. None when the hub has no such server.
fn server_fragment(shown: &Shown, name: &str, now: u64, steer: bool) -> Option<Html> {
    let url = shown.url(name)?;
    let mut h = Html::new();
    pending_section(&mut h, shown, Some(name), steer);
    approved_section(&mut h, shown, name, steer);
    h.raw("<section><h2>Relays</h2>");
    let relays: Vec<&RelayView> = (shown.relays.iter())
        .filter(|r| r.row.server_url.as_deref() == Some(url))
        .collect();
    if relays.is_empty() {
        h.raw("<p class=\"empty\">None yet.</p>");
    }
    relay_blocks(&mut h, shown, &relays, now, steer);
    h.raw("</section>");
    Some(h)
}

/// `/gitlab`'s relays: each relay, with, for an operator, the button that removes it.
fn relays_fragment(shown: &Shown, now: u64, steer: bool) -> Html {
    let mut h = Html::new();
    h.raw("<section><h2>Relays</h2>");
    if shown.relays.is_empty() {
        h.raw(if steer {
            "<p class=\"empty\">None yet. Add one below, or with <code>vk-hub token create \
             --kind gitlab</code> and <code>vk-gitlab join</code>.</p>"
        } else {
            "<p class=\"empty\">None yet. An operator enrolls a <code>vk-gitlab</code> with \
             <code>vk-hub token create --kind gitlab</code> and <code>vk-gitlab join</code>.</p>"
        });
    } else {
        relays_table(&mut h, shown, now, steer);
        h.raw("<p class=\"sub\"><a href=\"/updates\">Updates</a> lists each relay's ")
            .raw("update. If a relay's <code>[hub] allow</code> lists <code>update</code>, you ")
            .raw("can update the relay there.");
        if steer {
            h.raw(" If it lists <code>runners</code>, you can add runners to the relay from its ")
                .raw("row.");
        }
        h.raw("</p>");
    }
    h.raw("</section>");
    h
}

/// `/gitlab`'s runners of the relays bound to no server the hub has, which no server's page
/// shows: nothing when there are none.
fn waiting_fragment(shown: &Shown, now: u64, steer: bool) -> Html {
    let mut h = Html::new();
    let unbound: Vec<&RelayView> = (shown.relays.iter())
        .filter(|r| {
            !(shown.gitlabs.iter()).any(|(_, g)| r.row.server_url.as_deref() == Some(&g.url))
        })
        .filter(|r| {
            r.row
                .inventory
                .as_ref()
                .is_some_and(|i| !i.runners.is_empty())
        })
        .collect();
    if !unbound.is_empty() {
        h.raw("<section><h2>Runners waiting for their server</h2><p class=\"sub\">Their ")
            .raw("relays are bound to a server the hub does not have. Once the hub has that ")
            .raw("server, these runners show on its page.</p>");
        relay_blocks(&mut h, shown, &unbound, now, steer);
        h.raw("</section>");
    }
    h
}

/// *Pending* and, when nonempty, *Rejected*: servers, or projects of `server`, with
/// decision details and, for operators, decision forms.
fn pending_section(h: &mut Html, shown: &Shown, server: Option<&str>, steer: bool) {
    let of_server = |state| server.map_or_else(Vec::new, |name| projects_in(shown, name, state));
    let pending = of_server(ProjectState::Pending);
    let servers = server.is_none();
    h.raw("<section><h2>Pending</h2>");
    if servers && shown.pending.is_empty() {
        h.raw("<p class=\"empty\">No GitLab server waits for approval. When a relay reports ")
            .raw("a new server, the server waits here until an operator approves it.</p>");
    }
    if !servers && pending.is_empty() {
        h.raw("<p class=\"empty\">No project waits for approval. When a relay submits a job ")
            .raw("of a project the hub does not know yet, the project waits here until an ")
            .raw("operator approves it.</p>");
    }
    if servers && !shown.pending.is_empty() {
        h.raw("<h3>GitLab servers</h3>");
        if !steer {
            h.raw("<p class=\"sub\">An operator approves a server under a name, or rejects ")
                .raw("it. <code>vk-hub gitlabs approve &lt;url&gt; --name &lt;name&gt;</code> ")
                .raw("does the same approval. Check the server's certificate key first.</p>");
        }
        h.raw("<table class=\"grid\"><thead><tr><th>URL</th><th>certificate key sha256</th>")
            .raw("<th>reported by</th>");
        if steer {
            h.raw("<th>decide</th>");
        }
        h.raw("</tr></thead><tbody>");
        for p in &shown.pending {
            h.raw("<tr><td>").text(&p.url).raw("</td><td>");
            match &p.spki_sha256 {
                Some(spki) => h.raw("<code class=\"digest\">").node(spki).raw("</code>"),
                None => h.raw("<span class=\"sub\">none reported</span>"),
            };
            if let Some(v) = &p.version {
                h.raw("<br><span class=\"sub\">GitLab ")
                    .node(v)
                    .raw("</span>");
            }
            h.raw("</td><td>");
            for (n, (_, hostname, since)) in p.relays.iter().enumerate() {
                if n > 0 {
                    h.raw("<br>");
                }
                h.node(hostname).raw(" since ");
                pages::at(h, *since);
            }
            h.raw("</td>");
            if steer {
                h.raw("<td class=\"actions\">");
                approve_server_form(h, &p.url);
                server_button(h, REJECT_SERVER, &p.url, "Reject");
                h.raw("</td>");
            }
            h.raw("</tr>");
        }
        h.raw("</tbody></table>");
    }
    if let Some(name) = server
        && !pending.is_empty()
    {
        projects_form(h, shown, name, &pending, ProjectState::Pending, steer);
    }
    h.raw("</section>");
    let rejected = of_server(ProjectState::Rejected);
    if (!servers || shown.rejected.is_empty()) && rejected.is_empty() {
        return;
    }
    h.raw("<section><h2>Rejected</h2><p class=\"sub\">Their jobs are refused. Approving a ")
        .raw("rejected server or project takes the rejection back. Forgetting a rejection makes ")
        .raw("the server or project wait for approval again at its next job.</p>");
    if servers && !shown.rejected.is_empty() {
        h.raw("<h3>GitLab servers</h3><table class=\"grid\"><thead><tr><th>URL</th>")
            .raw("<th>rejected</th><th>by</th>");
        if steer {
            h.raw("<th>decide</th>");
        }
        h.raw("</tr></thead><tbody>");
        for (url, r) in &shown.rejected {
            h.raw("<tr><td>").text(url).raw("</td><td>");
            pages::at(h, r.rejected_at)
                .raw("</td><td>")
                .text(&r.rejected_by)
                .raw("</td>");
            if steer {
                h.raw("<td class=\"actions\">");
                approve_server_form(h, url);
                server_button(h, FORGET_SERVER, url, "Forget");
                h.raw("</td>");
            }
            h.raw("</tr>");
        }
        h.raw("</tbody></table>");
    }
    if let Some(name) = server
        && !rejected.is_empty()
    {
        projects_form(h, shown, name, &rejected, ProjectState::Rejected, steer);
    }
    h.raw("</section>");
}

/// *Approved projects*, when `server` has any: the projects whose jobs run, and for an
/// operator the form rejecting or forgetting them.
fn approved_section(h: &mut Html, shown: &Shown, server: &str, steer: bool) {
    let approved = projects_in(shown, server, ProjectState::Approved);
    if approved.is_empty() {
        return;
    }
    h.raw("<section><h2>Approved projects</h2><p class=\"sub\">Their jobs run. Rejecting a ")
        .raw("project refuses its next jobs. Forgetting a project makes it wait for approval ")
        .raw("again at its next job.</p>");
    projects_form(h, shown, server, &approved, ProjectState::Approved, steer);
    h.raw("</section>");
}

/// The ops deciding on a server, and on an instance's projects.
const APPROVE_SERVER: &str = "approve-server";
const REJECT_SERVER: &str = "reject-server";
const FORGET_SERVER: &str = "forget-server";
const APPROVE_PROJECTS: &str = "approve-projects";
const REJECT_PROJECTS: &str = "reject-projects";
const FORGET_PROJECTS: &str = "forget-projects";

/// An operator's form approving the server at `url` under a name. No CSRF field: the page
/// around the fragment sets the token as a header.
fn approve_server_form(h: &mut Html, url: &str) {
    h.raw("<form id=\"")
        .text(pages::preserved_id("approve", url))
        .raw("\" hx-preserve=\"true\" method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
        .raw(APPROVE_SERVER)
        .raw("\"><input type=\"hidden\" name=\"url\" value=\"")
        .text(url)
        .raw("\"><input type=\"text\" name=\"name\" aria-label=\"Name\" autocomplete=\"off\" ")
        .raw("spellcheck=\"false\" required size=\"10\" placeholder=\"name\">")
        .raw("<button class=\"primary\">Approve</button></form>");
}

/// A button posting `op` on the server at `url`.
fn server_button(h: &mut Html, op: &'static str, url: &str, label: &'static str) {
    h.raw("<form method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
        .raw(op)
        .raw("\"><input type=\"hidden\" name=\"url\" value=\"")
        .text(url)
        .raw("\"><button class=\"danger\">")
        .raw(label)
        .raw("</button></form>");
}

/// The most projects of one instance and state listed, so that ticking them all still fits the
/// largest form a page posts.
const MAX_LISTED_PROJECTS: usize = 500;

/// Instance `gitlab`'s `projects` in `state`, with linked paths and IDs. Pending and rejected
/// projects show their first refused job, submitting relay, first-seen time and refusal count;
/// approved projects show when and by whom they were approved. For an operator, a
/// form ticking some of them to approve, reject or forget together, each where it changes
/// something.
fn projects_form(
    h: &mut Html,
    shown: &Shown,
    gitlab: &str,
    projects: &[&ProjectView],
    state: ProjectState,
    steer: bool,
) {
    let approved = state == ProjectState::Approved;
    let mut table = Html::new();
    table
        .raw("<table class=\"grid\"><thead><tr>")
        .raw(if steer { "<th></th>" } else { "" })
        .raw("<th>project</th><th class=\"num\">ID</th>")
        .raw(if approved {
            "<th>approved</th><th>by</th>"
        } else {
            "<th>first job refused</th><th>by relay</th><th>since</th>\
             <th class=\"num\">jobs refused</th>"
        })
        .raw("</tr></thead><tbody>");
    for p in projects.iter().take(MAX_LISTED_PROJECTS) {
        table.raw("<tr>");
        if steer {
            table
                .raw("<td><input id=\"pick-")
                .raw(state.name())
                .raw("-")
                .text(gitlab)
                .raw("-")
                .text(p.id)
                .raw("\" hx-preserve=\"true\" type=\"checkbox\" name=\"project\" value=\"")
                .text(p.id)
                .raw("\" aria-label=\"")
                .text(p.id)
                .raw("\"></td>");
        }
        table
            .raw("<td><a href=\"")
            .text(super::projects::path(gitlab, p.id))
            .raw("\">");
        if p.row.path.is_empty() {
            table.raw("<span class=\"sub\">path not known</span>");
        } else {
            table.node(&p.row.path);
        }
        table
            .raw("</a></td><td class=\"num\">")
            .text(p.id)
            .raw("</td><td>");
        if approved {
            decided_cells(&mut table, &p.row);
            table.raw("</td></tr>");
            continue;
        }
        match (p.row.first_job, &p.row.first_job_url) {
            (Some(job), url) => {
                table.external_link(url.as_deref(), &format!("#{job}"));
            }
            (None, _) => {
                table.raw("-");
            }
        }
        table.raw("</td><td>");
        relay_cell(&mut table, &shown.relays, p.row.relay.as_deref());
        table.raw("</td><td>");
        pages::at(&mut table, p.row.since)
            .raw("</td><td class=\"num\">")
            .text(p.row.refused)
            .raw("</td></tr>");
    }
    table.raw("</tbody></table>");
    if let Some(more) = projects.len().checked_sub(MAX_LISTED_PROJECTS)
        && more > 0
    {
        table
            .raw("<p class=\"sub\">")
            .text(more)
            .raw(" more: <code>vk-hub gitlabs projects list ")
            .text(gitlab)
            .raw("</code> lists them all.</p>");
    }
    if !steer {
        h.html(&table);
        if state == ProjectState::Pending {
            h.raw("<p class=\"sub\">An operator approves them, as <code>vk-hub gitlabs ")
                .raw("projects approve ")
                .text(gitlab)
                .raw(" &lt;id&gt;…</code> does. After that, retry the job in GitLab.</p>");
        }
        return;
    }
    // The instance as shown: one added since under its name is not the one decided on.
    let url = (shown.gitlabs.iter())
        .find(|(name, _)| name == gitlab)
        .map_or("", |(_, row)| row.url.as_str());
    let mut form = Html::new();
    form.raw("<input type=\"hidden\" name=\"gitlab\" value=\"")
        .text(gitlab)
        .raw("\"><input type=\"hidden\" name=\"url\" value=\"")
        .text(url)
        .raw("\"><fieldset><legend>Projects</legend>")
        .raw("<button type=\"button\" class=\"secondary\" data-check=\"all\">All</button>")
        .raw("<button type=\"button\" class=\"secondary\" data-check=\"none\">None</button>")
        .html(&table)
        .raw("</fieldset>");
    decide_buttons(&mut form, state);
    h.raw("<form method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\" aria-label=\"")
        .raw(state.name())
        .raw(" projects\">")
        .html(&form)
        .raw("</form>");
}

/// The buttons deciding on projects in `state`, each where it changes something: approve,
/// reject and forget.
pub(super) fn decide_buttons(h: &mut Html, state: ProjectState) {
    if state != ProjectState::Approved {
        h.raw("<button class=\"primary\" name=\"op\" value=\"")
            .raw(APPROVE_PROJECTS)
            .raw("\">Approve</button>");
    }
    if state != ProjectState::Rejected {
        h.raw("<button class=\"danger\" name=\"op\" value=\"")
            .raw(REJECT_PROJECTS)
            .raw("\">Reject</button>");
    }
    h.raw("<button class=\"secondary\" name=\"op\" value=\"")
        .raw(FORGET_PROJECTS)
        .raw("\">Forget</button>");
}

/// The two cells of when and by whom `row` was last approved or rejected, `-` where not known.
fn decided_cells(h: &mut Html, row: &ProjectRow) {
    match row.decided_at {
        Some(at) => pages::at(h, at),
        None => h.raw("-"),
    };
    h.raw("</td><td>")
        .text(row.decided_by.as_deref().unwrap_or("-"));
}

/// The relay `id` names, by hostname, or marked removed; `-` for none.
pub(super) fn relay_cell(h: &mut Html, relays: &[RelayView], id: Option<&str>) {
    match id {
        Some(id) => match relays.iter().find(|r| r.id == id) {
            Some(r) => h.node(&r.row.hostname),
            None => h
                .raw("<code>")
                .text(crate::rollout::short_id(id))
                .raw("</code> <span class=\"sub\">removed</span>"),
        },
        None => h.raw("-"),
    };
}

/// Instance `gitlab`'s projects `shown` in `state`.
fn projects_in<'a>(shown: &'a Shown, gitlab: &str, state: ProjectState) -> Vec<&'a ProjectView> {
    (shown.projects.iter())
        .filter(|p| p.gitlab == gitlab && p.row.state == state)
        .collect()
}

/// Whether one of `relays` is bound to the GitLab server at `url`: while one is, the store
/// refuses to remove the server.
fn bound(relays: &[RelayView], url: &str) -> bool {
    relays
        .iter()
        .any(|r| r.row.server_url.as_deref() == Some(url))
}

/// Each relay, linking to it on its server's page: its reach, the GitLab server it is bound to
/// and what the hub makes of it, what it reports of that server, its version and runners, and
/// its last runner command while pending or failed, or after adding a runner still present
/// without a lane. With `steer`, Add runner on one that takes them, leading to its server's
/// page when it has one, and the button removing it.
fn relays_table(h: &mut Html, shown: &Shown, now: u64, steer: bool) {
    let relays = &shown.relays;
    h.raw("<div class=\"scroll\"><table class=\"grid\"><thead><tr><th>relay</th><th>state</th><th>last heard</th>")
        .raw("<th>server</th><th>GitLab</th><th>version</th><th class=\"num\">runners</th>")
        .raw("<th class=\"num\">concurrent</th>");
    if steer {
        h.raw("<th>change</th>");
    }
    h.raw("</tr></thead><tbody>");
    for r in relays {
        let inventory = r.row.inventory.as_ref();
        let page = relay_page(r);
        h.raw("<tr><td>");
        match &page {
            Some(href) => {
                h.raw("<a href=\"")
                    .text(href)
                    .raw("\"><strong>")
                    .node(&r.row.hostname)
                    .raw("</strong></a>");
            }
            None => {
                h.raw("<strong>").node(&r.row.hostname).raw("</strong>");
            }
        }
        h.raw(" <code class=\"sub\">")
            .text(crate::rollout::short_id(&r.id))
            .raw("</code> <a href=\"")
            .text(super::relays::detail_href(&r.id))
            .raw("\">Usage</a></td><td>")
            .raw(if r.connected {
                "<span class=\"badge ok\">connected</span>"
            } else {
                "<span class=\"badge bad\">unreachable</span>"
            });
        if r.row
            .protocol
            .is_some_and(|v| v < vk_hub_proto::gitlab::RELAY_WORK)
        {
            h.raw(" <span class=\"badge warn\">upgrade vk-gitlab: no new jobs</span>");
        }
        if let Some(c) = crate::relays::last_runner_command(shown.commands(&r.id)) {
            runner_command(h, shown, r, c, now, steer);
        }
        h.raw("</td><td>");
        match r.row.last_seen {
            Some(t) => super::fleet::time_ago(h, now, t),
            None => h.raw("never"),
        };
        h.raw("</td><td>");
        match &r.server {
            Some(status) => server_status(h, status),
            None => {
                h.raw("<span class=\"sub\">not reported yet</span>");
            }
        }
        h.raw("</td><td>");
        match inventory {
            Some(i) => {
                h.external_link(Some(&i.server.url), &i.server.url);
                if let Some(spki) = &i.server.spki_sha256 {
                    h.raw("<br><span class=\"sub\">certificate key sha256 <code class=\"digest\">")
                        .node(spki)
                        .raw("</code></span>");
                }
                if let Some(v) = &i.server.version {
                    h.raw("<br><span class=\"sub\">GitLab ")
                        .node(v)
                        .raw("</span>");
                }
            }
            None => {
                h.raw("-");
            }
        }
        h.raw("</td><td>")
            .node(inventory.map_or("-", |i| i.version.as_str()))
            .raw("</td><td class=\"num\">")
            .text(inventory.map_or(0, |i| i.runners.len()))
            .raw("</td><td class=\"num\">")
            .text(inventory.map_or(0, |i| i.concurrent))
            .raw("</td>");
        if steer {
            h.raw("<td class=\"actions\">");
            if crate::relays::add_runner_refusal(&r.row).is_none() {
                h.raw("<a href=\"")
                    .text(page.unwrap_or_else(|| super::relays::add_runner_href(&r.id)))
                    .raw("\">Add runner</a> ");
            }
            h.raw("<form method=\"post\" action=\"")
                .raw(PATH)
                .raw("\" hx-post=\"")
                .raw(PATH)
                .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
                .raw(REMOVE_RELAY)
                .raw("\"><input type=\"hidden\" name=\"relay\" value=\"")
                .text(&r.id)
                .raw("\"><button class=\"danger\">Remove</button></form></td>");
        }
        h.raw("</tr>");
    }
    h.raw("</tbody></table></div>");
}

/// Runner command `c` of relay `r` while it is under way or failed. Once done it is shown only
/// for an added runner the relay still has and that maps to no lane, saying so and linking an
/// operator to adding one.
fn runner_command(
    h: &mut Html,
    shown: &Shown,
    r: &RelayView,
    c: &RelayCommandRow,
    now: u64,
    steer: bool,
) {
    let Some((what, name)) = super::relays::runner_command_what(c) else {
        return;
    };
    let state = super::relays::runner_command_state(c, now);
    let added = |runner: &vk_hub_proto::gitlab::Runner| {
        runner.command.as_deref() == Some(c.command.id.as_str())
    };
    let kept = (r.row.inventory.as_ref()).is_some_and(|i| i.runners.iter().any(added));
    let unmapped = match state {
        Some(Ok(())) if kept && matches!(c.command.op, Operation::AddRunner { .. }) => {
            shown.unmapped(r, c.runner_id)
        }
        _ => None,
    };
    if state == Some(Ok(())) && unmapped.is_none() {
        return;
    }
    h.raw("<div class=\"sub\">")
        .raw(what)
        .raw(" <strong>")
        .node(name)
        .raw("</strong>: ");
    match state {
        None => {
            h.raw("<span class=\"badge busy\">pending</span>");
        }
        Some(Ok(())) => {
            h.raw("<span class=\"badge ok\">done</span>");
            if let Some(href) = unmapped {
                h.raw(" ");
                lane_notice(h, steer.then_some(href.as_str()));
            }
        }
        Some(Err(why)) => {
            h.raw("<span class=\"badge bad\">failed</span> ").text(why);
        }
    }
    h.raw("</div>");
}

/// A runner that maps to no lane: its jobs are refused, until an operator adds one at `href`.
fn lane_notice(h: &mut Html, href: Option<&str>) {
    h.raw("<span class=\"badge warn\">No lane: its jobs are refused</span>");
    if let Some(href) = href {
        h.raw(" <a href=\"").text(href).raw("\">Add a lane</a>");
    }
}

/// What the hub makes of a relay's server: its name once approved, else its URL and why not.
fn server_status(h: &mut Html, s: &ServerStatus) {
    match (s.state, &s.name) {
        (ServerState::Approved, Some(name)) => {
            h.raw("<strong>").text(name).raw("</strong>");
        }
        (state, _) => {
            h.text(&s.url).raw(" ").raw(match state {
                ServerState::Approved => "<span class=\"badge ok\">approved</span>",
                ServerState::Pending => "<span class=\"badge warn\">pending</span>",
                ServerState::Rejected => "<span class=\"badge bad\">rejected</span>",
                ServerState::Rebound => {
                    "<span class=\"badge bad\">reports another server: enroll it again</span>"
                }
                ServerState::Other => "<span class=\"badge\">unknown</span>",
            });
        }
    }
}

/// Each of `relays` with its runners: a heading with the relay's name, version, connection,
/// runner count and last runner command while pending or failed, or after adding a runner
/// still present without a lane, then its runners.
/// With `steer`, the link adding a runner to a relay that takes them, or what lets it.
fn relay_blocks(h: &mut Html, shown: &Shown, relays: &[&RelayView], now: u64, steer: bool) {
    for r in relays {
        let inventory = r.row.inventory.as_ref();
        h.raw("<div class=\"relay-head\" id=\"")
            .text(relay_anchor(&r.id))
            .raw("\"><h3>")
            .node(&r.row.hostname)
            .raw(" <code class=\"sub\">")
            .text(crate::rollout::short_id(&r.id))
            .raw("</code></h3><span class=\"sub\">");
        if let Some(i) = inventory {
            h.node(&i.version).raw(" · ");
        }
        let count = inventory.map_or(0, |i| i.runners.len());
        h.text(count)
            .raw(if count == 1 { " runner" } else { " runners" })
            .raw(" · <a href=\"")
            .text(super::relays::detail_href(&r.id))
            .raw("\">Usage</a></span>")
            .raw(if r.connected {
                "<span class=\"badge ok\">connected</span>"
            } else {
                "<span class=\"badge bad\">unreachable</span>"
            });
        if r.row
            .protocol
            .is_some_and(|v| v < vk_hub_proto::gitlab::RELAY_WORK)
        {
            h.raw("<span class=\"badge warn\">upgrade vk-gitlab: no new jobs</span>");
        }
        if steer && crate::relays::add_runner_refusal(&r.row).is_none() {
            h.raw("<a href=\"")
                .text(super::relays::add_runner_href(&r.id))
                .raw("\">Add runner</a>");
        }
        if let Some(c) = crate::relays::last_runner_command(shown.commands(&r.id)) {
            runner_command(h, shown, r, c, now, steer);
        }
        h.raw("</div>");
        if steer && let Some(i) = inventory {
            if !i.allow.iter().any(|a| a == ALLOW_RUNNERS) {
                h.raw("<p class=\"sub\">Add <code>").raw(ALLOW_RUNNERS).raw(
                    "</code> to this relay's <code>[hub] allow</code> to add runners here.</p>",
                );
            } else if r.row.protocol.unwrap_or(0) < vk_hub_proto::gitlab::LANES {
                h.raw("<p class=\"sub\">Update this relay to add runners here.</p>");
            }
        }
        runners_table(h, shown, r, now, steer);
    }
}

/// The ID of relay `id`'s block on its server's page.
fn relay_anchor(id: &str) -> String {
    format!("relay-{id}")
}

/// Relay `r` on its server's page, if the hub has its server.
pub(super) fn relay_page(r: &RelayView) -> Option<String> {
    let name = r.server.as_ref()?.name.as_deref()?;
    Some(format!("{}#{}", server_path(name), relay_anchor(&r.id)))
}

/// The runners of relay `r`: each one's name and GitLab ID, where it comes from, where its jobs
/// go, its state, its jobs against its limit and its last answer from GitLab, as the relay last
/// said; what the hub's scheduler makes of it folded under each. With `steer`, each runner the
/// hub schedules links to its lane's form, or to adding one, and one added on the hub has the
/// button removing it.
fn runners_table(h: &mut Html, shown: &Shown, r: &RelayView, now: u64, steer: bool) {
    let Some(inventory) = &r.row.inventory else {
        h.raw("<p class=\"empty\">Not reported yet.</p>");
        return;
    };
    if inventory.runners.is_empty() {
        h.raw("<p class=\"empty\">No runners.</p>");
        return;
    }
    h.raw("<table class=\"grid runners\"><thead><tr><th>runner</th><th>source</th>")
        .raw("<th>lane</th><th>placement</th><th>state</th><th class=\"num\">jobs</th>")
        .raw("<th>last GitLab answer</th></tr></thead><tbody>");
    for runner in &inventory.runners {
        let report = (r.row.report.iter())
            .flat_map(|rep| &rep.runners)
            .find(|rep| rep.name == runner.name);
        let load = (r.row.heartbeat.iter())
            .flat_map(|hb| &hb.runners)
            .find(|l| l.name == runner.name);
        let p = &runner.placement;
        h.raw("<tr class=\"runner\"><td><strong>")
            .node(&runner.name)
            .raw("</strong>");
        if let Some(id) = runner.runner_id {
            h.raw("<br><span class=\"sub\">GitLab ID ")
                .text(id)
                .raw("</span>");
        }
        let origin = crate::relays::runner_origin(runner, shown.commands(&r.id), now);
        if steer
            && matches!(
                origin,
                RunnerOrigin::Hub {
                    added_by: Some(_),
                    removing: false
                }
            )
            && runner.runner_id.is_some()
        {
            super::relays::remove_runner_button(h, &r.id, &runner.name);
        }
        h.raw("</td><td>").raw(super::relays::origin_text(origin));
        let (key, mapping) = shown.lane_of(r, runner.runner_id);
        let lane = (key.as_ref().filter(|_| steer)).map(|(gitlab, id)| {
            super::lanes::edit_href(&crate::policy::LaneId::Runner {
                gitlab: gitlab.clone(),
                id: *id,
            })
        });
        h.raw("</td><td>");
        match mapping {
            Some(m) => {
                h.raw("<a href=\"")
                    .raw(super::lanes::PATH)
                    .raw("\">weight ")
                    .text(m.weight);
                if let Some(max) = m.max_slots {
                    h.raw(", max ").text(max);
                }
                h.raw("</a>");
                if let Some(href) = &lane {
                    h.raw(" <a href=\"").text(href).raw("\">Edit lane</a>");
                }
            }
            // Its server approved, its GitLab ID known and the policy read: it maps to none.
            None if key.is_some() && shown.policy.is_ok() => lane_notice(h, lane.as_deref()),
            None => {
                h.raw("-");
            }
        }
        h.raw("</td><td>");
        h.text(crate::store::envelope_text(p.envelope));
        if let Some(m) = mapping {
            h.raw(" · runs on ");
            super::lanes::runs_on(h, m, &shown.nodes);
        }
        h.raw("</td><td>");
        if !runner.verified {
            h.raw("<span class=\"badge bad\">token not verified</span> ");
        }
        match report {
            Some(rep) => {
                h.raw(runner_badge(rep.state));
                if let Some(m) = &rep.message {
                    h.raw(" <span class=\"sub\">").node(m).raw("</span>");
                }
            }
            None => {
                h.raw("-");
            }
        }
        h.raw("</td><td class=\"num\">");
        match load {
            Some(l) => h.text(l.jobs),
            None => h.raw("-"),
        };
        h.raw(" / ");
        match runner.limit {
            Some(n) => h.text(n),
            None => h.raw("-"),
        };
        h.raw("</td><td>");
        match load.and_then(|l| l.last_answer_at.map(|t| (t, l.last_status))) {
            Some((t, status)) => {
                super::fleet::time_ago(h, now, t);
                if let Some(status) = status {
                    h.raw(" · HTTP ").text(status);
                }
            }
            None => {
                h.raw("-");
            }
        }
        h.raw("</td></tr><tr class=\"more\"><td colspan=\"7\"><details class=\"more\" data-keep=\"runner/")
            .text(&r.id)
            .raw("/")
            .text(&runner.name)
            .raw("\"><summary>Details</summary><dl class=\"facts\"><dt>class</dt><dd>")
            .text(mapping.map_or("-".to_string(), |m| m.class.to_string()))
            .raw("</dd><dt>requests</dt><dd>");
        match load {
            Some(l) => h.text(l.requests),
            None => h.raw("-"),
        };
        h.raw("</dd>");
        match key.as_ref().and_then(|key| shown.arbitration.get(key)) {
            Some(view) => arbitration_facts(h, view),
            None => {
                h.raw("<dt>waiting</dt><dd>0</dd><dt>offered / held / jobs</dt><dd>-</dd>")
                    .raw("<dt>demand</dt><dd>-</dd><dt>waits for</dt><dd>-</dd>");
            }
        }
        h.raw("</dl></details></td></tr>");
    }
    h.raw("</tbody></table>");
}

/// The runner's waiting, offered and held request counts, job count, oldest request's wait,
/// recent admission outcomes, backoff, and reason its oldest request or a queued job waits.
fn arbitration_facts(h: &mut Html, view: &crate::jobs::ArbitrationView) {
    h.raw("<dt>waiting</dt><dd>").text(view.waiting);
    if let Some(secs) = view.wait_secs {
        h.raw(" <span class=\"sub\">").text(secs).raw("s</span>");
    }
    h.raw("</dd><dt>offered / held / jobs</dt><dd>")
        .text(view.offers)
        .raw(" / ")
        .text(view.holds)
        .raw(" / ")
        .text(view.jobs)
        .raw("</dd><dt>demand</dt><dd>")
        .text(view.demand);
    if let Some(secs) = view.backoff_secs {
        h.raw(" · backoff ").text(secs).raw("s");
    }
    h.raw("</dd><dt>waits for</dt><dd>")
        .text(view.reason.unwrap_or("-"))
        .raw("</dd>");
}

/// A runner's state as a badge.
fn runner_badge(state: RunnerState) -> &'static str {
    match state {
        RunnerState::Polling => "<span class=\"badge ok\">polling</span>",
        RunnerState::WaitingCapacity => "<span class=\"badge busy\">waiting for capacity</span>",
        RunnerState::ServerPending => "<span class=\"badge warn\">server not approved</span>",
        RunnerState::Unhealthy => "<span class=\"badge bad\">unhealthy</span>",
        RunnerState::TokenRefused => "<span class=\"badge bad\">token refused</span>",
        RunnerState::Other => "<span class=\"badge\">unknown</span>",
    }
}

/// The op removing a relay.
const REMOVE_RELAY: &str = "remove-relay";

/// A button posting the removal of the GitLab server named `name`: `remove` of a `server`, not
/// of a key's `name`. No CSRF field: the page around the fragment sets the token as a header.
fn remove_server_button(h: &mut Html, name: &str) {
    h.raw("<form method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"remove\">")
        .raw("<input type=\"hidden\" name=\"server\" value=\"")
        .text(name)
        .raw("\"><button class=\"danger\">Remove</button></form>");
}

/// An operator's form issuing a relay's enrollment token, outside the live fragment: a plain
/// POST answered by a page of its own showing the token, as for a node's.
fn add_relay_form(h: &mut Html, auth: &Auth) {
    h.raw("<section><h2>Add a relay</h2><form method=\"post\" action=\"")
        .raw(fleet::TOKEN_PATH)
        .raw("\">");
    csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"kind\" value=\"gitlab\">")
        .raw("<input type=\"hidden\" name=\"ttl\" value=\"3600\">")
        .raw("<button class=\"primary\">Issue a relay token, valid an hour</button></form>")
        .raw("<p class=\"sub\">The token works once. A <code>vk-gitlab</code> redeems it with ")
        .raw("<code>vk-gitlab join</code>, like a token from <code>vk-hub token create --kind ")
        .raw("gitlab</code>. The token is shown a single time.</p></section>");
}

/// The op adding a GitLab server.
const ADD_SERVER: &str = "add-server";

/// An operator's form adding a GitLab server, outside the live fragment: a plain POST.
fn add_server_form(h: &mut Html, auth: &Auth) {
    h.raw("<section><h2>Add a GitLab server</h2><form class=\"wide\" method=\"post\" ")
        .raw("action=\"")
        .raw(PATH)
        .raw("\">");
    csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"")
        .raw(ADD_SERVER)
        .raw("\"><label for=\"gitlab-name\">Name</label>")
        .raw("<input id=\"gitlab-name\" type=\"text\" name=\"name\" autocomplete=\"off\" ")
        .raw("spellcheck=\"false\" required placeholder=\"gl\">")
        .raw("<label for=\"gitlab-url\">URL</label>")
        .raw("<input id=\"gitlab-url\" type=\"url\" name=\"url\" autocomplete=\"off\" ")
        .raw("spellcheck=\"false\" required placeholder=\"https://gitlab.example.com\">")
        .raw("<button class=\"primary\">Add</button></form>")
        .raw("<p class=\"sub\">Like <code>vk-hub gitlabs add</code>, this approves the ")
        .raw("server before a relay reports it. The name is what registry namespaces and egress ")
        .raw("rules call the server. It uses lowercase letters, digits and <code>-</code>. The ")
        .raw("URL is the one the server's relays name in their <code>[gitlab] url</code>.</p>")
        .raw("</section>");
}

/// The keys', servers', relays' and waiting runners' fragments, as one rendering for every page
/// showing them: with the buttons for an operator's, without for a viewer's. The keys' first.
pub(super) fn events(hub: &Arc<Hub>, steer: bool) -> sse::Events {
    let keys: sse::Render = {
        let hub = hub.clone();
        Arc::new(move || {
            let views = crate::clients::views(&hub)?;
            Ok(fragment(&views, crate::now_secs(), steer).into_string())
        })
    };
    let servers: sse::Render = {
        let hub = hub.clone();
        Arc::new(move || {
            let shown = Shown::read(&hub, For::Servers)?;
            Ok(servers_fragment(&shown, steer).into_string())
        })
    };
    let relays: sse::Render = {
        let hub = hub.clone();
        Arc::new(move || {
            let shown = Shown::read(&hub, For::Relays)?;
            Ok(relays_fragment(&shown, crate::now_secs(), steer).into_string())
        })
    };
    let waiting: sse::Render = {
        let hub = hub.clone();
        Arc::new(move || {
            let shown = Shown::read(&hub, For::Relays)?;
            Ok(waiting_fragment(&shown, crate::now_secs(), steer).into_string())
        })
    };
    sse::Events::from([
        (EVENT, keys),
        (GITLAB_EVENT, servers),
        (RELAYS_EVENT, relays),
        (WAITING_EVENT, waiting),
    ])
}

/// Render server `name`'s fragment for its page's stream, or a notice if the server is gone.
pub(super) fn server_render(hub: &Arc<Hub>, name: &str, steer: bool) -> sse::Render {
    let (hub, name) = (hub.clone(), name.to_string());
    Arc::new(move || {
        let shown = Shown::read(&hub, For::Server(&name))?;
        Ok(
            match server_fragment(&shown, &name, crate::now_secs(), steer) {
                Some(fragment) => fragment.into_string(),
                None => "<p class=\"message\">The hub no longer has this GitLab server.</p>".into(),
            },
        )
    })
}

/// The API keys' page: the keys, then their instances.
fn fragment(views: &[KeyView], now: u64, steer: bool) -> Html {
    let keys: Vec<&KeyView> = views.iter().collect();
    let mut h = Html::new();
    h.raw("<section><h2>API keys</h2>");
    if keys.is_empty() {
        h.raw(if steer {
            "<p class=\"empty\">none: create one below or with <code>vk-hub keys create</code>"
        } else {
            "<p class=\"empty\">none: <code>vk-hub keys create</code> creates one"
        });
        h.raw("</p>");
    } else {
        keys_table(&mut h, &keys, views, now, steer);
    }
    h.raw("</section><section><h2>Instances</h2>");
    instances_table(
        &mut h,
        &keys,
        views,
        now,
        "none: no client has used a key yet",
    );
    h.raw("</section>");
    h
}

/// The keys `rows` of all the keys `views`. With `steer`, a working key carries the button that
/// revokes it; under a name [`target`] would remove keys of, the newest carries the button that
/// removes them all.
fn keys_table(h: &mut Html, rows: &[&KeyView], views: &[KeyView], now: u64, steer: bool) {
    let working: HashSet<&str> = views
        .iter()
        .filter(|v| v.row.live(now))
        .map(|v| v.row.name.as_str())
        .collect();
    let mut removable: HashMap<&str, &KeyView> = HashMap::new();
    for v in views
        .iter()
        .filter(|v| !working.contains(v.row.name.as_str()))
    {
        let newest = removable.entry(&v.row.name).or_insert(v);
        if v.row.created_at >= newest.row.created_at {
            *newest = v;
        }
    }
    h.raw("<table class=\"grid\"><thead><tr>")
        .raw("<th>name</th><th>key</th><th>scopes</th><th>pools</th><th>largest</th>")
        .raw("<th>created</th><th>by</th><th>state</th><th>last heard</th>")
        .raw("<th class=\"num\">instances</th><th class=\"num\">jobs</th>")
        .raw("<th>principal ID</th>");
    if steer {
        h.raw("<th>change</th>");
    }
    h.raw("</tr></thead><tbody>");
    for &v in rows {
        key_row(h, v, views, now);
        if steer {
            h.raw("<td class=\"actions\">");
            if v.row.live(now) {
                change_button(h, KeyOp::Revoke, "Revoke", &v.row.name);
            } else if removable
                .get(v.row.name.as_str())
                .is_some_and(|newest| std::ptr::eq(*newest, v))
            {
                change_button(h, KeyOp::Remove, "Remove", &v.row.name);
            }
            h.raw("</td>");
        }
        h.raw("</tr>");
    }
    h.raw("</tbody></table>");
}

/// The instances shown of the keys `rows` of all the keys `views`; `empty` when there are none.
fn instances_table(h: &mut Html, rows: &[&KeyView], views: &[KeyView], now: u64, empty: &str) {
    if rows.iter().all(|v| shown(views, v, now).next().is_none()) {
        h.raw("<p class=\"empty\">").text(empty).raw("</p>");
        return;
    }
    h.raw("<table class=\"grid\"><thead><tr>")
        .raw("<th>key</th><th>host</th><th>instance</th><th>program</th><th>runners</th>")
        .raw("<th>last heard</th><th class=\"num\">reservations</th>")
        .raw("<th class=\"num\">queued</th><th class=\"num\">running</th></tr></thead><tbody>");
    for v in rows {
        for i in shown(views, v, now) {
            instance_row(h, &v.row, i, now);
        }
    }
    h.raw("</tbody></table>");
}

/// Whether instance `i` of key `v` is one a working key shows too, while `v` no longer works and `i` holds nothing: the same client, now using
/// another key, which would otherwise show twice.
fn superseded(views: &[KeyView], v: &KeyView, i: &InstanceView, now: u64) -> bool {
    let w = i.work;
    !v.row.live(now)
        && !i.row.instance.is_empty()
        && (w.reservations, w.queued, w.running) == (0, 0, 0)
        && views.iter().any(|o| {
            o.row.live(now) && o.instances.iter().any(|j| j.row.instance == i.row.instance)
        })
}

/// The instances of key `v` to show: those not [`superseded`].
fn shown<'a>(
    views: &'a [KeyView],
    v: &'a KeyView,
    now: u64,
) -> impl Iterator<Item = &'a InstanceView> {
    (v.instances.iter()).filter(move |i| !superseded(views, v, i, now))
}

/// Key `v`'s row, left open for an operator's button; `views` all the keys, to count only the
/// instances shown ([`superseded`]).
fn key_row(h: &mut Html, v: &KeyView, views: &[KeyView], now: u64) {
    let k = &v.row;
    let scopes: Vec<&str> = k.scopes.iter().map(|s| s.name()).collect();
    let pools: Vec<&str> = (k.pools.iter())
        .map(|p| if p == ANY_POOL { "any" } else { p })
        .collect();
    h.raw("<tr><td>")
        .text(&k.name)
        .raw("</td><td><code>vkk_")
        .text(&k.prefix)
        .raw("…</code></td><td>")
        .text(scopes.join(", "))
        .raw("</td><td>")
        .text(match pools.join(", ") {
            p if p.is_empty() => pages::dash(),
            p => p,
        })
        .raw("</td><td>")
        .text(
            k.max_envelope
                .map_or_else(pages::dash, crate::store::envelope_text),
        )
        .raw("</td><td>");
    pages::at(h, k.created_at)
        .raw("</td><td>")
        .text(&k.created_by)
        .raw("</td><td>");
    if k.revoked_at.is_some() {
        h.raw("<span class=\"badge bad\">revoked</span>");
    } else if k.expires_at <= now {
        h.raw("<span class=\"badge warn\">expired</span>");
    } else {
        h.raw("expires ");
        pages::at(h, k.expires_at);
    }
    h.raw("</td><td>");
    match v.last_seen() {
        Some(t) => heard_at(h, now, t, k.live(now)),
        None => {
            h.raw("-");
        }
    }
    h.raw("</td><td class=\"num\">")
        .text(shown(views, v, now).count())
        .raw("</td><td class=\"num\">");
    // The jobs page takes only a SHA-256 for a key: what the hub stores a key under.
    if vk_hub_proto::valid_sha256(&v.id) {
        h.raw("<a href=\"")
            .raw(super::jobs::PATH)
            .raw("?key=")
            .text(&v.id)
            .raw("\">")
            .text(v.jobs)
            .raw("</a>");
    } else {
        h.text(v.jobs);
    }
    h.raw("</td><td><code>").text(&v.id).raw("</code></td>");
}

/// A button posting `op` on the key named `name`. No CSRF field: the page around the fragment
/// sets the token as a header.
fn change_button(h: &mut Html, op: KeyOp, label: &'static str, name: &str) {
    h.raw("<form method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
        .raw(op.name())
        .raw("\"><input type=\"hidden\" name=\"name\" value=\"")
        .text(name)
        .raw("\"><button class=\"danger\">")
        .raw(label)
        .raw("</button></form>");
}

/// An operator's form creating a key, outside the live fragment: a plain POST, answered by a
/// page of its own showing the key, so it is never sent in a fragment shared by every page.
fn create_form(h: &mut Html, auth: &Auth) {
    h.raw("<section><h2>Create an API key</h2><form class=\"wide\" method=\"post\" action=\"")
        .raw(PATH)
        .raw("\">");
    csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"create\">")
        .raw("<label for=\"key-name\">Name</label>")
        .raw("<input id=\"key-name\" type=\"text\" name=\"name\" autocomplete=\"off\" ")
        .raw("spellcheck=\"false\" required placeholder=\"deploy\">")
        .raw("<label for=\"key-pools\">Pools</label>")
        .raw("<input id=\"key-pools\" type=\"text\" name=\"pools\" autocomplete=\"off\" ")
        .raw("spellcheck=\"false\" placeholder=\"ci, build or *\">")
        .raw("<fieldset><legend>Scopes</legend><label><input type=\"checkbox\" name=\"scope\" ")
        .raw("value=\"jobs\" checked> jobs</label><label><input type=\"checkbox\" ")
        .raw("name=\"scope\" value=\"capacity\"> capacity</label><label><input ")
        .raw("type=\"checkbox\" name=\"scope\" value=\"metrics\"> metrics</label></fieldset>")
        .raw("<label for=\"key-mem\">Largest memory</label>")
        .raw("<input id=\"key-mem\" type=\"text\" name=\"max_mem\" autocomplete=\"off\" ")
        .raw("placeholder=\"any, or 16G\">")
        .raw("<label for=\"key-cpus\">Largest CPUs</label>")
        .raw("<input id=\"key-cpus\" type=\"text\" inputmode=\"numeric\" name=\"max_cpus\" ")
        .raw("autocomplete=\"off\" placeholder=\"any, or 8\">")
        .raw("<label for=\"key-disk\">Largest disk</label>")
        .raw("<input id=\"key-disk\" type=\"text\" name=\"max_disk\" autocomplete=\"off\" ")
        .raw("placeholder=\"any, or 64G\">")
        .raw("<label for=\"key-ttl\">Valid for</label><select id=\"key-ttl\" name=\"ttl\">");
    for days in KEY_TTLS {
        h.raw("<option value=\"")
            .text(days)
            .raw("\">")
            .text(days)
            .raw(" days</option>");
    }
    h.raw("</select><button class=\"primary\">Create</button></form>")
        .raw("<p class=\"sub\">This works like <code>vk-hub keys create</code>. Scope ")
        .raw("<code>jobs</code> gives the client API except job submission, which needs an ")
        .raw("enrolled relay. Scope <code>capacity</code> only asks for room. Scope ")
        .raw("<code>metrics</code> only reads the fleet's metrics, for Prometheus, and needs ")
        .raw("no pool; the <a href=\"")
        .raw(super::utilization::GRAFANA_PATH)
        .raw("\" download>Grafana dashboard</a> charts them. Separate pools with commas, or use <code>*</code> for any. Give a job's largest memory and disk ")
        .raw("as <code>&lt;n&gt;K|M|G|T</code>. Memory must be at least <code>1M</code>. A ")
        .raw("limit left empty is unbounded. The key is shown a single time.</p></section>");
}

/// `POST /clients`: create (`create`), revoke (`revoke`) or remove (`remove`) a key, or add
/// (`add-server`) or remove (`remove` with a `server`) a GitLab server, as the operator session's
/// principal, as `vk-hub keys create|revoke` and `vk-hub gitlabs add|remove` do.
pub(super) async fn action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &FleetSite,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(actions::refused(htmx, status, text)),
    };
    match field(&form, "op") {
        Some("create") => create(ui, &auth, &form).await,
        Some("revoke") => revoke(ui, site, htmx, &auth, &form, KeyOp::Revoke).await,
        Some("remove") if field(&form, "server").is_some() => {
            remove_server(ui, site, htmx, &auth, &form).await
        }
        Some("remove") => revoke(ui, site, htmx, &auth, &form, KeyOp::Remove).await,
        Some(ADD_SERVER) => add_server(ui, &auth, &form).await,
        Some(REMOVE_RELAY) => remove_relay(ui, site, htmx, &auth, &form).await,
        Some(op @ (APPROVE_SERVER | REJECT_SERVER | FORGET_SERVER)) => {
            decide_server(ui, htmx, &auth, &form, op).await
        }
        Some(op @ (APPROVE_PROJECTS | REJECT_PROJECTS | FORGET_PROJECTS)) => {
            decide_projects(ui, site, htmx, &auth, &form, op).await
        }
        _ => Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "No such action.",
        )),
    }
}

/// Create the key `form` asks for, and show it this once with how a client sends it.
/// Its policy is checked as the CLI's: by [`crate::store::Db::create_api_key`], which refuses
/// a bad name, pool or lifetime, and its limits parsed as the CLI parses them.
async fn create(ui: &Ui, auth: &Auth, form: &[(String, String)]) -> Result<Response<Body>> {
    let refused = |why: String| refused_page(auth, "API key", KEYS_PATH, &why);
    let mut scopes = Vec::new();
    for (_, s) in form.iter().filter(|(k, _)| k == "scope") {
        match crate::parse_scope(s) {
            Ok(scope) => scopes.push(scope),
            Err(why) => return Ok(refused(why)),
        }
    }
    let pools: Vec<String> = field(form, "pools")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    let limit = |name: &str| field(form, name).map(str::trim).filter(|v| !v.is_empty());
    let max_mem = match limit("max_mem").map(crate::parse_mem_size).transpose() {
        Ok(v) => v,
        Err(why) => return Ok(refused(format!("largest memory {why}"))),
    };
    let max_cpus = match limit("max_cpus").map(str::parse::<u32>).transpose() {
        Ok(v) => v,
        Err(_) => return Ok(refused("largest CPUs: expected a whole number".into())),
    };
    let max_disk = match limit("max_disk").map(crate::parse_size).transpose() {
        Ok(v) => v,
        Err(why) => return Ok(refused(format!("largest disk {why}"))),
    };
    let Some(days) = field(form, "ttl")
        .and_then(|t| t.parse::<u64>().ok())
        .filter(|d| KEY_TTLS.contains(d))
    else {
        return Ok(refused("not one of the form's lifetimes".into()));
    };
    let policy = KeyPolicy::with_limits(scopes, pools, max_mem, max_cpus, max_disk);
    let name = field(form, "name").unwrap_or("").to_string();
    let ttl = Duration::from_secs(days.saturating_mul(86_400));
    let (hub, principal, named) = (ui.hub.clone(), auth.session.principal(), name.clone());
    let created = blocking(move || {
        Ok(hub
            .db
            .create_api_key(&named, &policy, ttl, &principal, crate::now_secs()))
    })
    .await?;
    let (key, row) = match created {
        Ok(created) => created,
        Err(e) if e.is::<KeyRefused>() => return Ok(refused(e.to_string())),
        Err(e) => return Err(e),
    };
    ui.hub.clients_changed();
    // The key itself is never logged: it is the credential.
    eprintln!(
        "vk-hub: ui: {} created API key {name}",
        auth.session.principal()
    );
    let mut main = Html::new();
    main.raw("<h1>API key</h1><p>Key <strong>")
        .text(&row.name)
        .raw("</strong> works until ");
    pages::at(&mut main, row.expires_at)
        .raw(". It is shown only this once, so copy it now.</p><pre>")
        .text(&key)
        .raw("</pre><p>Store it where only its holder can read it. A client sends it to the ")
        .raw("hub's client API at <code>");
    match &ui.hub.node_url {
        Some(url) => main.text(url),
        None => main.raw("&lt;hub-url&gt;"),
    };
    main.raw("</code>, as <code>Authorization: Bearer &lt;key&gt;</code>. A GitLab runner ")
        .raw("does not need a key. Instead, <code>vk-gitlab</code> enrolls as a relay, from ")
        .raw("GitLab's Overview.</p><p><a href=\"")
        .raw(KEYS_PATH)
        .raw("\">Back to the API keys</a></p>");
    Ok(page(fleet::layout("API key", KEYS_PATH, auth, &main)))
}

/// A plain form's refusal, `why`, as a page titled `title` leading back to `back`.
fn refused_page(auth: &Auth, title: &str, back: &'static str, why: &str) -> Response<Body> {
    let mut main = Html::new();
    main.raw("<p class=\"message\">")
        .text(format!("Refused: {why}."))
        .raw("</p><p><a href=\"")
        .raw(back)
        .raw("\">")
        .raw(if back == KEYS_PATH {
            "Back to the API keys"
        } else {
            "Back to the GitLab servers"
        })
        .raw("</a></p>");
    let mut resp = page(fleet::layout(title, back, auth, &main));
    *resp.status_mut() = StatusCode::BAD_REQUEST;
    resp
}

/// Add the GitLab server `form` names, checked and audited by
/// [`crate::store::Db::add_gitlab`] as for `vk-hub gitlabs add`, then back to the servers' page.
/// The relays bound to it are told it is approved.
async fn add_server(ui: &Ui, auth: &Auth, form: &[(String, String)]) -> Result<Response<Body>> {
    let name = field(form, "name").unwrap_or("").trim().to_string();
    let url = field(form, "url").unwrap_or("").to_string();
    let (hub, principal, named) = (ui.hub.clone(), auth.session.principal(), name.clone());
    let added = blocking(move || {
        let added = hub
            .db
            .add_gitlab(&named, &url, &principal, crate::now_secs());
        if let Ok(row) = &added {
            crate::relays::server_changed(&hub, &row.url)?;
        }
        Ok(added)
    })
    .await?;
    let row = match added {
        Ok(row) => row,
        Err(e) if e.is::<GitlabRefused>() => {
            return Ok(refused_page(
                auth,
                "GitLab server",
                GITLAB_PATH,
                &e.to_string(),
            ));
        }
        Err(e) => return Err(e),
    };
    ui.hub.clients_changed();
    eprintln!(
        "vk-hub: ui: {} added GitLab instance {name} at {}",
        auth.session.principal(),
        row.url
    );
    Ok(see_other(GITLAB_PATH))
}

/// Remove the GitLab server `form` names (`server`) once confirmed, as `vk-hub gitlabs remove`
/// does. The question names the server as it was added, and the store removes it only if it
/// still is, so a namesake added since is left alone; it refuses while a relay is bound to it
/// ([`crate::store::Db::remove_gitlab_as_seen`]).
async fn remove_server(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
) -> Result<Response<Body>> {
    let name = field(form, "server").unwrap_or("").to_string();
    let (hub, named) = (ui.hub.clone(), name.clone());
    let row = blocking(move || hub.db.gitlab(&named)).await?;
    let Some(row) = row else {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such GitLab server.",
        ));
    };
    let mut detail = Html::new();
    detail
        .raw("<p><strong>")
        .text(&name)
        .raw("</strong>: ")
        .text(&row.url)
        .raw(", added by ")
        .text(&row.created_by)
        .raw("</p>");
    let ask = actions::Ask {
        path: PATH.to_string(),
        back: GITLAB_PATH.to_string(),
        op: "remove".to_string(),
        what: "Remove this GitLab server? Its projects' approvals are removed with it. If a \
               relay reports the server again, the server waits for approval. The server's \
               name stays taken until its jobs leave the history."
            .into(),
        detail,
        asked: vec![
            ("server", name.clone()),
            ("added", format!("{} {}", row.created_at, row.url)),
        ],
    };
    if let Some(asked) = actions::ask_first(&site.questions, fleet::layout, htmx, auth, form, &ask)?
    {
        return Ok(asked);
    }
    let (hub, principal, named) = (ui.hub.clone(), auth.session.principal(), name.clone());
    let done = blocking(move || {
        Ok(hub
            .db
            .remove_gitlab_as_seen(&named, &row, &principal, crate::now_secs()))
    })
    .await?;
    match done {
        Ok(true) => {}
        Ok(false) => {
            return Ok(actions::refused(
                htmx,
                StatusCode::NOT_FOUND,
                "There is no such GitLab server.",
            ));
        }
        Err(e) if e.is::<GitlabRefused>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e}."),
            ));
        }
        Err(e) => return Err(e),
    }
    ui.hub.clients_changed();
    eprintln!(
        "vk-hub: ui: {} removed GitLab instance {name}",
        auth.session.principal()
    );
    if !htmx {
        return Ok(see_other(GITLAB_PATH));
    }
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\">")
        .text(format!("Removed GitLab server {name}."))
        .raw("</div>");
    Ok(actions::swap_none(super::html_response(StatusCode::OK, h)))
}

/// Remove the relay `form` names (`relay`) once confirmed, as `vk-hub relays remove` does: its
/// key is no longer pinned and its session ends ([`crate::relays::remove`]).
async fn remove_relay(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
) -> Result<Response<Body>> {
    let id = field(form, "relay").unwrap_or("").to_string();
    let (hub, wanted) = (ui.hub.clone(), id.clone());
    let relay = if vk_hub_proto::valid_id(&id) {
        blocking(move || crate::relays::detail(&hub, &wanted)).await?
    } else {
        None
    };
    let Some(relay) = relay else {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such relay.",
        ));
    };
    let mut detail = Html::new();
    detail
        .raw("<p><strong>")
        .node(&relay.row.hostname)
        .raw("</strong> <code>")
        .text(&relay.id)
        .raw("</code>");
    if let Some(s) = &relay.server {
        detail.raw(", GitLab ").text(crate::relays::server_text(s));
    }
    detail.raw("</p>");
    let ask = actions::Ask {
        path: PATH.to_string(),
        back: GITLAB_PATH.to_string(),
        op: REMOVE_RELAY.to_string(),
        what: "Remove this relay? The hub stops trusting the relay's key and ends its \
               session. The relay takes no more jobs, and can no longer follow or settle jobs \
               under way. To enroll it again, you need a new token and `vk-gitlab join \
               --replace`."
            .into(),
        detail,
        asked: vec![("relay", id.clone())],
    };
    if let Some(asked) = actions::ask_first(&site.questions, fleet::layout, htmx, auth, form, &ask)?
    {
        return Ok(asked);
    }
    let (hub, principal, wanted) = (ui.hub.clone(), auth.session.principal(), id.clone());
    let removed = blocking(move || crate::relays::remove(&hub, &principal, &wanted)).await?;
    if !removed {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such relay.",
        ));
    }
    eprintln!(
        "vk-hub: ui: {} removed relay {id}",
        auth.session.principal()
    );
    if !htmx {
        return Ok(see_other(GITLAB_PATH));
    }
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\">Removed relay ")
        .node(&relay.row.hostname)
        .raw(".</div>");
    Ok(actions::swap_none(super::html_response(StatusCode::OK, h)))
}

/// Approve the server at the `url` `form` names under its `name`, as `vk-hub gitlabs approve`
/// does, or reject it or forget its rejection, as `vk-hub gitlabs reject|forget` do; its relays
/// are told. Refusals, such as a name taken, are shown as the store gives them.
async fn decide_server(
    ui: &Ui,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    op: &str,
) -> Result<Response<Body>> {
    let url = field(form, "url").unwrap_or("").to_string();
    let name = field(form, "name").unwrap_or("").trim().to_string();
    let (hub, principal, op_, named) = (
        ui.hub.clone(),
        auth.session.principal(),
        op.to_string(),
        name.clone(),
    );
    let done = blocking(move || {
        let now = crate::now_secs();
        let done = match op_.as_str() {
            APPROVE_SERVER => hub
                .db
                .add_gitlab(&named, &url, &principal, now)
                .map(|row| (row.url, true)),
            REJECT_SERVER => hub.db.reject_gitlab(&url, &principal, now),
            _ => hub.db.forget_gitlab(&url, &principal, now),
        };
        if let Ok((url, true)) = &done {
            crate::relays::server_changed(&hub, url)?;
        }
        Ok(done)
    })
    .await?;
    let (url, changed) = match done {
        Ok(done) => done,
        Err(e) if e.is::<GitlabRefused>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e}."),
            ));
        }
        Err(e) => return Err(e),
    };
    let said = match (op, changed) {
        (APPROVE_SERVER, _) => format!("Approved GitLab server {url} as {name}."),
        (REJECT_SERVER, true) => format!("Rejected GitLab server {url}."),
        (REJECT_SERVER, false) => format!("GitLab server {url} was rejected already."),
        (_, true) => format!("Forgot the rejection of GitLab server {url}."),
        (_, false) => format!("GitLab server {url} was not rejected."),
    };
    if changed {
        eprintln!(
            "vk-hub: ui: {} {}",
            auth.session.principal(),
            match op {
                APPROVE_SERVER => format!("added GitLab instance {name} at {url}"),
                REJECT_SERVER => format!("rejected GitLab server {url}"),
                _ => format!("forgot rejected GitLab server {url}"),
            }
        );
    }
    if !htmx {
        return Ok(see_other(GITLAB_PATH));
    }
    Ok(fleet::said_so(&said))
}

/// What a project's page posts as `from`, for its decision to lead back to it.
pub(super) const FROM_PROJECT: &str = "project";

/// Approve, reject or forget the projects of instance `gitlab` `form` ticks (`project`, or
/// `projects` as a list once asked), as `vk-hub gitlabs projects approve|reject|forget` do,
/// only while the instance is still at the `url` the form showed; approving or rejecting keeps
/// the path recorded. Rejecting or forgetting an approved project is asked first: its next jobs
/// are refused, while those under way go on. Posted from a project's page (`from`), it names
/// that one project, and a plain form's answer leads back to its page unless it was forgotten.
async fn decide_projects(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    op: &str,
) -> Result<Response<Body>> {
    let gitlab = field(form, "gitlab").unwrap_or("").to_string();
    let url = field(form, "url").unwrap_or("").to_string();
    let mut ids = Vec::new();
    let listed = (form.iter())
        .filter(|(k, _)| k == "project")
        .map(|(_, id)| id.as_str())
        .chain(
            field(form, "projects")
                .into_iter()
                .flat_map(|ids| ids.split(',')),
        );
    for id in listed {
        match id.parse::<u64>() {
            Ok(id) if id > 0 => ids.push(id),
            _ => {
                return Ok(actions::refused(
                    htmx,
                    StatusCode::BAD_REQUEST,
                    "Refused: not a project ID.",
                ));
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "Tick at least one project.",
        ));
    }
    let from_page = field(form, "from") == Some(FROM_PROJECT);
    if from_page && ids.len() != 1 {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "Refused: a project's page can decide only on that one project.",
        ));
    }
    if from_page && !crate::store::valid_gitlab_name(&gitlab) {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "Refused: not a GitLab instance's name.",
        ));
    }
    let back = if from_page {
        super::projects::path(&gitlab, ids[0])
    } else {
        server_path(&gitlab)
    };
    // Of the projects to reject or forget, those approved as asked about: the store refuses the
    // decision should they have changed since.
    let mut asked_approved = None;
    if op != APPROVE_PROJECTS {
        let (hub, named, wanted) = (ui.hub.clone(), gitlab.clone(), ids.clone());
        let approved = blocking(move || hub.db.approved_projects(&named, &wanted)).await?;
        // Check confirmations even when no projects remain approved; refuse the answer if
        // any were approved when asked.
        if !approved.is_empty() || field(form, "confirm") == Some("yes") {
            let mut detail = Html::new();
            detail
                .raw("<p>Approved, of <strong>")
                .text(&gitlab)
                .raw("</strong>: ");
            for (n, (id, path)) in approved.iter().enumerate() {
                if n > 0 {
                    detail.raw(", ");
                }
                if path.is_empty() {
                    detail.raw("project ");
                } else {
                    detail.node(path).raw(" ");
                }
                detail.raw("<code>").text(id).raw("</code>");
            }
            detail.raw("</p>");
            let mut asked = vec![
                ("gitlab", gitlab.clone()),
                ("url", url.clone()),
                (
                    "projects",
                    (ids.iter().map(u64::to_string))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ];
            if from_page {
                asked.push(("from", FROM_PROJECT.to_string()));
            }
            // Asked about these: the answer is refused should which are approved change since.
            let approved_ids = (approved.iter().map(|(id, _)| id.to_string()))
                .collect::<Vec<_>>()
                .join(",");
            asked.push(("approved", approved_ids));
            let ask = actions::Ask {
                path: PATH.to_string(),
                back: back.clone(),
                op: op.to_string(),
                what: if op == REJECT_PROJECTS {
                    "Reject these approved projects? Their next jobs are refused until an \
                     operator approves them again."
                        .into()
                } else {
                    "Forget these approved projects? Their next job waits for approval again, \
                     and is refused until an operator approves them."
                        .into()
                },
                detail,
                asked,
            };
            if let Some(asked) =
                actions::ask_first(&site.questions, fleet::layout, htmx, auth, form, &ask)?
            {
                return Ok(asked);
            }
        }
        asked_approved = Some(approved.into_iter().map(|(id, _)| id).collect::<Vec<_>>());
    }
    let (hub, principal, op_, named) = (
        ui.hub.clone(),
        auth.session.principal(),
        op.to_string(),
        gitlab.clone(),
    );
    let done = blocking(move || {
        let now = crate::now_secs();
        let refs: Vec<ProjectRef> = (ids.iter())
            .map(|&id| ProjectRef { id, path: None })
            .collect();
        let seen = (named.as_str(), url.as_str());
        let approved = asked_approved.as_deref();
        Ok(match op_.as_str() {
            APPROVE_PROJECTS => (hub.db).decide_projects_as_seen(
                seen,
                approved,
                &refs,
                Decision::Approve,
                &principal,
                now,
            ),
            REJECT_PROJECTS => (hub.db).decide_projects_as_seen(
                seen,
                approved,
                &refs,
                Decision::Reject,
                &principal,
                now,
            ),
            _ => (hub.db).forget_projects_as_seen(seen, approved, &ids, &principal, now),
        })
    })
    .await?;
    let n = match done {
        Ok(n) => n,
        Err(e) if e.is::<GitlabRefused>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {e}."),
            ));
        }
        Err(e) => return Err(e),
    };
    let done = match op {
        APPROVE_PROJECTS => "approved",
        REJECT_PROJECTS => "rejected",
        _ => "forgot",
    };
    if n > 0 {
        ui.hub.clients_changed();
        ui.hub.touch();
        eprintln!(
            "vk-hub: ui: {} {done} {n} project(s) of GitLab instance {gitlab}",
            auth.session.principal()
        );
    }
    if !htmx {
        // A forgotten project has no page left to go back to: its server's.
        let server = server_path(&gitlab);
        return Ok(see_other(if op == FORGET_PROJECTS {
            &server
        } else {
            &back
        }));
    }
    Ok(fleet::said_so(&format!(
        "{} {n} project(s) of {gitlab}.",
        match op {
            APPROVE_PROJECTS => "Approved",
            REJECT_PROJECTS => "Rejected",
            _ => "Forgot",
        }
    )))
}

/// Redirect after a plain-form post to a hub path, falling back to `/clients` if `to` is an
/// invalid header value. Paths built from checked names are valid header values.
pub(super) fn see_other(to: &str) -> Response<Body> {
    let mut resp = Response::new(Body::default());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(to).unwrap_or(HeaderValue::from_static(PATH)),
    );
    resp
}

/// What a revoke or remove of the keys named `name` acts on, as `vk-hub keys revoke <name>`:
/// its working key, revoked (`revoke`), or with none working those that no longer work,
/// removed (`remove`). The op, and those keys.
fn target<'a>(views: &'a [KeyView], name: &str, now: u64) -> Option<(KeyOp, Vec<&'a KeyView>)> {
    let named = views.iter().filter(|v| v.row.name == name);
    let (working, dead): (Vec<&KeyView>, Vec<&KeyView>) = named.partition(|v| v.row.live(now));
    match (working.is_empty(), dead.is_empty()) {
        (false, _) => Some((KeyOp::Revoke, working)),
        (true, false) => Some((KeyOp::Remove, dead)),
        (true, true) => None,
    }
}

/// Revoke or remove the keys named in `form` once confirmed, as [`target`] finds them; `op`
/// must be what it would do, so a button shown before the keys changed acts on nothing, and the
/// store acts only if, as it writes, it would still do so to the keys confirmed.
async fn revoke(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    op: KeyOp,
) -> Result<Response<Body>> {
    let name = field(form, "name").unwrap_or("").to_string();
    let hub = ui.hub.clone();
    let views = blocking(move || crate::clients::views(&hub)).await?;
    let now = crate::now_secs();
    let Some((wanted, keys)) = target(&views, &name, now) else {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such key.",
        ));
    };
    if wanted != op {
        return Ok(actions::refused(
            htmx,
            StatusCode::CONFLICT,
            "Refused: it changed since you looked. Look at it again.",
        ));
    }
    let (reservations, jobs) =
        keys.iter()
            .flat_map(|v| &v.instances)
            .fold((0usize, 0usize), |(r, j), i| {
                (
                    r.saturating_add(i.work.reservations),
                    j.saturating_add(i.work.queued)
                        .saturating_add(i.work.running),
                )
            });
    let mut detail = Html::new();
    detail.raw("<p><strong>").text(&name).raw("</strong>: ");
    for (n, v) in keys.iter().enumerate() {
        if n > 0 {
            detail.raw(", ");
        }
        detail.raw("<code>vkk_").text(&v.row.prefix).raw("…</code>");
    }
    detail
        .raw("; ")
        .text(reservations)
        .raw(" reservation(s), ")
        .text(jobs)
        .raw(" job(s) queued or running</p>");
    let ids: Vec<String> = keys.iter().map(|v| v.id.clone()).collect();
    // Back to the API keys page.
    let back = KEYS_PATH;
    let ask = actions::Ask {
        path: PATH.to_string(),
        back: back.to_string(),
        op: op.name().to_string(),
        what: match (op, keys.len()) {
            (KeyOp::Revoke, _) => {
                "Revoke this API key? The key stops working immediately. Whoever holds it can \
                 no longer reserve or place anything, nor follow or settle its jobs under way."
                    .into()
            }
            (KeyOp::Remove, 1) => {
                "Remove this API key, which no longer works? Its client instances are removed \
                 with it, and its name becomes free again. Its jobs stay in the history."
                    .into()
            }
            (KeyOp::Remove, _) => {
                "Remove these API keys, which no longer work? Their client instances are \
                 removed with them, and their name becomes free again. Their jobs stay in the \
                 history."
                    .into()
            }
        },
        detail,
        asked: vec![("name", name.clone()), ("keys", ids.join(","))],
    };
    if let Some(asked) = actions::ask_first(&site.questions, fleet::layout, htmx, auth, form, &ask)?
    {
        return Ok(asked);
    }
    let (hub, principal, named) = (ui.hub.clone(), auth.session.principal(), name.clone());
    let done = blocking(move || {
        Ok(hub
            .db
            .revoke_api_keys_as_seen(&named, op, &ids, &principal, crate::now_secs()))
    })
    .await?;
    let done = match done {
        Ok(done) => done,
        Err(e) if e.is::<KeysChanged>() => {
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                "Refused: it changed since you were asked. Look at it again.",
            ));
        }
        Err(e) => return Err(e),
    };
    if !done {
        return Ok(actions::refused(
            htmx,
            StatusCode::NOT_FOUND,
            "There is no such key.",
        ));
    }
    ui.hub.clients_changed();
    let (said, done) = match op {
        KeyOp::Revoke => (format!("Revoked API key {name}."), "revoked"),
        KeyOp::Remove => (
            format!("Removed the API key(s) named {name} that no longer worked."),
            "removed",
        ),
    };
    eprintln!(
        "vk-hub: ui: {} {done} API key {name}",
        auth.session.principal()
    );
    if !htmx {
        return Ok(see_other(back));
    }
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\">")
        .text(&said)
        .raw("</div>");
    Ok(actions::swap_none(super::html_response(StatusCode::OK, h)))
}

/// Instance `i` of key `key`: all that it said made display-safe again ([`Html::node`]), a
/// runner's URL linked only when it is a plain web link. Under a key that no longer works, the
/// key says so and the instance is never shown connected: it can no longer be.
fn instance_row(h: &mut Html, key: &KeyRow, i: &InstanceView, now: u64) {
    let r = &i.row;
    h.raw("<tr><td>").text(&key.name);
    key_gone(h, key, now);
    h.raw("</td><td>");
    or_dash(h, &r.hostname);
    h.raw("</td><td>");
    if r.instance.is_empty() {
        h.raw("<span class=\"sub\">unknown instance</span>");
    } else {
        h.raw("<code>").node(&r.instance).raw("</code>");
    }
    h.raw("</td><td>");
    or_dash(h, &format!("{} {}", r.program, r.version));
    h.raw("</td><td>");
    if r.runners.is_empty() {
        h.raw("-");
    }
    for (n, runner) in r.runners.iter().enumerate() {
        if n > 0 {
            h.raw("<br>");
        }
        h.node(&runner.name).raw(" · pool ").node(&runner.pool);
        if !runner.url.is_empty() {
            h.raw(" · ").external_link(Some(&runner.url), &runner.url);
        }
    }
    h.raw("</td><td>");
    // 0 for an instance known only by what it holds, heard from before memory recalls.
    if r.last_seen == 0 {
        h.raw("-");
    } else {
        heard_at(h, now, r.last_seen, key.live(now));
    }
    let w = i.work;
    h.raw("</td><td class=\"num\">")
        .text(w.reservations)
        .raw("</td><td class=\"num\">")
        .text(w.queued)
        .raw("</td><td class=\"num\">")
        .text(w.running)
        .raw("</td></tr>");
}

/// Show a client's `value`, or `-` if blank.
fn or_dash(h: &mut Html, value: &str) {
    match value.trim() {
        "" => h.raw("-"),
        v => h.node(v),
    };
}

/// A badge after the name of `key` when it no longer works.
fn key_gone(h: &mut Html, key: &KeyRow, now: u64) {
    if key.revoked_at.is_some() {
        h.raw(" <span class=\"badge bad\">key revoked</span>");
    } else if key.expires_at <= now {
        h.raw(" <span class=\"badge warn\">key expired</span>");
    }
}

/// When `then` was, marked connected when within [`CLIENT_ACTIVE_SECS`] of `now` through a key
/// that works (`live`).
fn heard_at(h: &mut Html, now: u64, then: u64, live: bool) {
    if live && now.saturating_sub(then) <= CLIENT_ACTIVE_SECS {
        h.raw("<span class=\"badge ok\">connected</span> ");
    }
    super::fleet::time_ago(h, now, then);
}

#[cfg(test)]
mod tests {
    use vk_hub_proto::client::ClientRunner;

    use super::*;
    use crate::jobs::Work;
    use crate::store::{ClientRow, Scope};

    fn key(name: &str) -> KeyRow {
        KeyRow {
            name: name.into(),
            prefix: "0123abcd".into(),
            scopes: vec![Scope::Jobs, Scope::Capacity],
            pools: vec!["ci".into()],
            max_envelope: None,
            created_at: 100,
            created_by: "uid 0".into(),
            expires_at: 10_000,
            revoked_at: None,
        }
    }

    fn instance(name: &str, last_seen: u64) -> InstanceView {
        InstanceView {
            row: ClientRow {
                key_name: "gitlab".into(),
                instance: name.into(),
                first_seen: 100,
                last_seen,
                hello_at: None,
                program: String::new(),
                version: String::new(),
                hostname: String::new(),
                concurrent: None,
                runners: Vec::new(),
            },
            work: Work::default(),
        }
    }

    #[test]
    fn instances_show_what_they_said_and_whether_they_are_connected() {
        let mut said = instance("s_1", 1000);
        said.row.hostname = "ci-1".into();
        said.row.program = "vk-gitlab".into();
        said.row.version = "0.91.1".into();
        said.row.runners = vec![
            ClientRunner {
                name: "docker".into(),
                url: "https://gitlab.example.com".into(),
                pool: "ci".into(),
                limit: None,
            },
            // The hub strips credentials before storage. If any reach the renderer,
            // show the URL as text, never as a link.
            ClientRunner {
                name: "shell".into(),
                url: "https://user:pass@gitlab.example.com".into(),
                pool: "ci".into(),
                limit: None,
            },
        ];
        said.work = Work {
            reservations: 1,
            queued: 2,
            running: 3,
        };
        let views = [
            KeyView {
                id: "ab".repeat(32),
                row: key("gitlab"),
                instances: vec![said, instance("", 999 - CLIENT_ACTIVE_SECS)],
                jobs: 7,
            },
            KeyView {
                id: "cd".repeat(32),
                row: KeyRow {
                    revoked_at: Some(200),
                    ..key("old")
                },
                instances: Vec::new(),
                jobs: 0,
            },
            KeyView {
                id: "ef".repeat(32),
                row: KeyRow {
                    pools: vec![ANY_POOL.into()],
                    expires_at: 1000,
                    ..key("lapsed")
                },
                instances: vec![instance("gone", 0)],
                jobs: 0,
            },
        ];
        let page = fragment(&views, 1000, false).into_string();
        for want in [
            "<td>gitlab</td><td><code>vkk_0123abcd…</code></td><td>jobs, capacity</td>",
            &format!("<a href=\"/jobs?key={}\">7</a>", "ab".repeat(32)),
            &format!("<td><code>{}</code></td>", "ab".repeat(32)),
            "<span class=\"badge bad\">revoked</span>",
            "<td>jobs, capacity</td><td>ci</td><td>-</td><td><time",
            "</td><td>expires <time",
            "<td>lapsed</td><td><code>vkk_0123abcd…</code></td><td>jobs, capacity</td>\
             <td>any</td>",
            "<span class=\"badge warn\">expired</span>",
            // Known only by what it holds: no contact to show, for it or its key.
            "<td><code>gone</code></td><td>-</td><td>-</td><td>-</td>",
            "</td><td>-</td><td class=\"num\">0</td>",
            "<td>gitlab</td><td>ci-1</td><td><code>s_1</code></td><td>vk-gitlab 0.91.1</td>",
            "docker · pool ci · <a href=\"https://gitlab.example.com\" target=\"_blank\" \
             rel=\"noopener noreferrer\">https://gitlab.example.com</a>",
            "shell · pool ci · https://user:pass@gitlab.example.com</td>",
            "<td class=\"num\">1</td><td class=\"num\">2</td><td class=\"num\">3</td>",
            "<td>-</td><td><span class=\"sub\">unknown instance</span></td><td>-</td><td>-</td>",
        ] {
            assert!(page.contains(want), "{want}: {page}");
        }
        // Heard from just now: connected; 181 seconds ago: no longer.
        assert_eq!(page.matches("badge ok\">connected").count(), 2, "{page}");

        assert!(!page.contains("<form"), "{page}");

        let none = fragment(&[], 1000, false).into_string();
        assert!(none.contains("<code>vk-hub keys create</code>"), "{none}");
        assert!(none.contains("no client has used a key yet"), "{none}");
    }

    /// An instance seen through a key that no longer works is never shown connected, and its
    /// key says why. The same instance shown under a working key, holding nothing, is not
    /// shown again: it is the client that moved to the new key.
    #[test]
    fn instances_of_a_key_that_no_longer_works_are_not_live() {
        let view = |id: &str, row: KeyRow, instances| KeyView {
            id: id.repeat(32),
            row,
            instances,
            jobs: 0,
        };
        let mut holding = instance("s_2", 990);
        holding.work.running = 1;
        let views = [
            view(
                "ab",
                KeyRow {
                    revoked_at: Some(500),
                    ..key("vk-gitlab")
                },
                vec![instance("s_1", 990), holding],
            ),
            view(
                "cd",
                KeyRow {
                    created_at: 500,
                    ..key("vk-gitlab")
                },
                vec![instance("s_1", 995)],
            ),
        ];
        let page = fragment(&views, 1000, false).into_string();
        assert_eq!(page.matches("<code>s_1</code>").count(), 1, "{page}");
        assert!(
            page.contains(
                "<td>vk-gitlab <span class=\"badge bad\">key revoked</span></td><td>-</td>\
                 <td><code>s_2</code>"
            ),
            "{page}"
        );
        // The working key's row and its instance only.
        assert_eq!(page.matches("badge ok\">connected").count(), 2, "{page}");
        // The revoked key counts the instance it shows, not the one that moved on.
        let revoked = page.split("<td>vk-gitlab</td>").nth(1).unwrap();
        let revoked = revoked.split("</tr>").next().unwrap();
        assert!(revoked.contains("<td class=\"num\">1</td>"), "{revoked}");

        // Without a working key showing it, it is shown, marked.
        let page = fragment(&views[..1], 1000, false).into_string();
        assert_eq!(page.matches("<code>s_1</code>").count(), 1, "{page}");
        assert!(!page.contains("connected"), "{page}");
    }

    /// An operator's fragment offers to revoke a working key, and to remove one that no
    /// longer works only when no working key holds its name: removing acts on the name.
    #[test]
    fn an_operator_revokes_working_keys_and_removes_dead_ones() {
        let view = |id: &str, row: KeyRow| KeyView {
            id: id.repeat(32),
            row,
            instances: Vec::new(),
            jobs: 0,
        };
        let views = [
            view("ab", key("gitlab")),
            view(
                "cd",
                KeyRow {
                    revoked_at: Some(200),
                    ..key("gitlab")
                },
            ),
            view(
                "ef",
                KeyRow {
                    expires_at: 1000,
                    ..key("old")
                },
            ),
        ];
        let page = fragment(&views, 1000, true).into_string();
        assert_eq!(page.matches(">Revoke</button>").count(), 1, "{page}");
        assert_eq!(page.matches(">Remove</button>").count(), 1, "{page}");
        assert!(
            page.contains("name=\"name\" value=\"old\"><button class=\"danger\">Remove"),
            "{page}"
        );
        assert!(!page.contains("_csrf"), "{page}");
        assert_eq!(
            target(&views, "gitlab", 1000).map(|(op, k)| (op, k.len())),
            Some((KeyOp::Revoke, 1))
        );
        assert_eq!(
            target(&views, "old", 1000).map(|(op, k)| (op, k.len())),
            Some((KeyOp::Remove, 1))
        );
        assert!(target(&views, "none", 1000).is_none());

        // Several that no longer work under one name: one button, on the newest, removing all.
        let views = [
            view(
                "ab",
                KeyRow {
                    revoked_at: Some(200),
                    ..key("gitlab")
                },
            ),
            view(
                "cd",
                KeyRow {
                    created_at: 300,
                    expires_at: 1000,
                    ..key("gitlab")
                },
            ),
            view(
                "ef",
                KeyRow {
                    created_at: 200,
                    revoked_at: Some(250),
                    ..key("gitlab")
                },
            ),
        ];
        let page = fragment(&views, 1000, true).into_string();
        assert_eq!(page.matches(">Remove</button>").count(), 1, "{page}");
        let newest = page.split("<td>gitlab</td>").nth(2).unwrap();
        let newest = newest.split("</tr>").next().unwrap();
        assert!(newest.contains(">Remove</button>"), "{page}");
        assert_eq!(
            target(&views, "gitlab", 1000).map(|(op, k)| (op, k.len())),
            Some((KeyOp::Remove, 3))
        );
    }

    /// A runner with a request waiting: how many and the oldest's wait, its offered, held and
    /// jobs, its demand with its backoff, and why it waits.
    #[test]
    fn a_waiting_runner_shows_its_load_backoff_and_reason() {
        let view = crate::jobs::ArbitrationView {
            waiting: 2,
            wait_secs: Some(12),
            offers: 1,
            holds: 3,
            jobs: 4,
            demand: "recently empty",
            backoff_secs: Some(5),
            reason: Some("tenant cap"),
            oldest: Some("a".into()),
        };
        let mut h = Html::new();
        arbitration_facts(&mut h, &view);
        assert_eq!(
            h.into_string(),
            "<dt>waiting</dt><dd>2 <span class=\"sub\">12s</span></dd>\
             <dt>offered / held / jobs</dt><dd>1 / 3 / 4</dd>\
             <dt>demand</dt><dd>recently empty · backoff 5s</dd><dt>waits for</dt><dd>tenant cap</dd>"
        );
    }
}
