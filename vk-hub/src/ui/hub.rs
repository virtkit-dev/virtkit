//! The hub itself: Administration → *Hub* at [`PATH`], charting its own host's usage as a
//! registry's *Usage* tab charts a registry's ([`super::usage`]); and its update, in the
//! `/updates` section ([`updates`]) and the `/hub/action` handler, using the same update path
//! as `vk-hub update` ([`crate::update`]).

use std::sync::Arc;

use anyhow::Result;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};

use super::fleet::FleetSite;
use super::html::Html;
use super::usage::{Host, Range, View};
use super::{Auth, Body, Ui, actions, blocking, decode_form, field, page, updates};
use crate::server::Hub;
use crate::store::{Program, Role};
use crate::usage::Source;

/// The hub's page.
pub(super) const PATH: &str = "/hub";

/// The event its page follows, `/events/hub?<range's query>`.
pub(super) const EVENT: &str = "hub";

/// Where the hub's update is posted.
pub(super) const ACTION_PATH: &str = "/hub/action";

/// The one hub there is to update, by this ID.
const ID: &str = "hub";

/// The hub, as its update shows it, checked and started as `vk-hub update` starts it.
pub(super) static KIND: updates::Kind = updates::Kind {
    noun: "hub",
    heading: "Hub",
    column: "HUB",
    program: Program::Hub,
    note: "The hub copies the release and settles its jobs. It takes no new job and waits for \
           queued jobs to start on a node. If a job is left waiting, the update fails and \
           nothing changes. Then the hub stops accepting connections, and new ones wait. It \
           runs the release in its place and hands it its listeners. Pages and peers \
           reconnect. If the release does not come up, the hub rolls back to the binary it ran \
           before, once its supervisor restarts <code>vk-hub serve</code>.",
    question: "Update the hub? The hub settles its jobs, then runs the release in its place. \
               Connections wait meanwhile. If the release does not come up, the hub goes back \
               to the binary it runs now, once its supervisor restarts it.",
    // Never offline: the hub serves the page.
    command_ttl: std::time::Duration::ZERO,
    allow: "<code>[update] allow</code>",
    allow_downgrade: "<code>[update] allow_downgrade</code>",
    started: |_, program, version, id| {
        format!(
            "The hub is updating itself to {program} {version} (update {id}). This page \
             reconnects once the hub runs the release."
        )
    },
    ops: updates::Ops {
        find: |hub, id| Ok((id == ID).then(|| peer(hub))),
        check: |hub, _, release| crate::update::check(hub, release),
        issue: |hub, actor, _, release, running| {
            crate::update::start_as_shown(hub, actor, release, running)
        },
    },
};

/// The hub as its update shows it.
fn peer(hub: &Hub) -> updates::Peer {
    let status = crate::update::status(hub);
    updates::Peer {
        id: ID.to_string(),
        hostname: "this hub".to_string(),
        page: None,
        action: ACTION_PATH.to_string(),
        version: Some(status.version),
        connected: true,
        takes_updates: status.allowed,
        allows_downgrade: Some(status.allows_downgrade),
        requires_signed: status.requires_signed,
        reported: status.update,
        last: status.last.map(|l| updates::Issued {
            id: l.id,
            version: l.version,
            issued_at: l.at,
            expires_at: u64::MAX,
            outcome: l.outcome,
        }),
    }
}

/// The hub, as `/updates` shows its update: none for a hub that does not update itself.
pub(super) fn updatables(hub: &Hub) -> Vec<updates::Peer> {
    let peer = peer(hub);
    if peer.takes_updates.is_none() {
        return Vec::new();
    }
    vec![peer]
}

/// `POST /hub/action`: `op=update`, an operator's update of the hub, asked again first.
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
    if field(&form, "op") != Some("update") {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "No such action.",
        ));
    }
    updates::update(ui, site, htmx, &auth, &form, &KIND, ID).await
}

/// `GET /hub[?range=…]`: the hub's host usage over the range, followed live.
pub(super) async fn get(query: Option<&str>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let form = decode_form(query.unwrap_or("").as_bytes());
    let Some(range) = Range::of(field(&form, "range")) else {
        return Ok(super::message(StatusCode::NOT_FOUND, "No such range."));
    };
    let hub = ui.hub.clone();
    let (view, own) = blocking(move || {
        let view = View::read(&hub, &Source::hub(), range)?;
        anyhow::Ok((view, hub.own.host()))
    })
    .await?;
    let mut main = Html::new();
    main.raw("<h1>Hub</h1>");
    if let Some(own) = own.as_ref().filter(|o| !o.hostname.is_empty()) {
        main.raw("<p class=\"sub\">Runs on ")
            .node(&own.hostname)
            .raw(".</p>");
    }
    super::usage::ranges(&mut main, PATH, view.range());
    main.raw("<div id=\"detail\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT)
        .raw("?")
        .text(super::usage::query(view.range()))
        .raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\" sse-close=\"close\">")
        .html(&detail(own.as_ref(), &view))
        .raw("</div>");
    Ok(page(super::fleet::layout("Hub", PATH, auth, &main)))
}

/// The page's fragment over `range`, for `/events/hub?<range's query>`.
pub(super) fn live_render(hub: &Arc<Hub>, range: Range) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || {
        let view = View::read(&hub, &Source::hub(), range)?;
        Ok(detail(hub.own.host().as_ref(), &view).into_string())
    })
}

/// The hub's host usage below the page's heading and ranges.
fn detail(own: Option<&crate::health::OwnHost>, view: &View) -> Html {
    let mut h = Html::new();
    view.section(&mut h, &Host::hub(own));
    h
}
