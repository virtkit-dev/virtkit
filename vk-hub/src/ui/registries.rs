//! The registries the hub manages: `/registries`, each one's page at `/registry/<id>`, and an
//! operator's steering of one, posted to `/registry/<id>/action`. The registry keeps its own
//! UI; these pages show what it reports and what the hub asks of it. `/updates` lists their
//! versions and updates ([`updates`]); an update, from there or a registry's page, is asked
//! again first ([`actions::ask_first`]).

use anyhow::Result;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use vk_hub_proto::Outcome;
use vk_hub_proto::registry::{
    DEFAULT_EVICT_TO_PERCENT, DeleteKind, FlatSetting, GcPolicy, RepoUsage, valid_flat_prefix,
    valid_repository,
};

use super::fleet::FleetSite;
use super::html::Html;
use super::pages::{self, end_section, header_cells, kv, kv_node, section};
use super::usage::{Host, Range, View};
use super::{Auth, Body, Ui, actions, blocking, field, message, page, updates};
use crate::egress::blocked::Instances;
use crate::registries::{self as ops, RegistryView};
use crate::store::{
    FlatEdit, NamespaceRow, NotEnrolled, Program, RegistryCommandRow, RegistryRow, Release, Role,
    TokenKeyRow,
};
use crate::usage::Source;
use vk_hub_proto::registry::Operation;

/// The registries' list.
pub(super) const PATH: &str = "/registries";

/// A registry's page: this, then its ID.
pub(super) const DETAIL_PREFIX: &str = "/registry/";

/// The registry an action path `/registry/<id>/action` is for.
pub(super) fn action_target(path: &str) -> Option<&str> {
    path.strip_prefix(DETAIL_PREFIX)?
        .strip_suffix("/action")
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// The registry a page path `/registry/<id>` shows.
pub(super) fn detail_target(path: &str) -> Option<&str> {
    path.strip_prefix(DETAIL_PREFIX)
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// A registry's job access, as its row and its page say it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum JobAccess {
    /// It does not take the hub's tokens (`[hub] tokens`).
    Off,
    /// It takes tokens, but jobs cannot get one yet: why.
    SetupNeeded(&'static str),
    /// A newer signing key is out; the one it applied still signs.
    Updating,
    /// Jobs get tokens; it has this many storage areas.
    Configured(usize),
}

impl JobAccess {
    /// Job access for `row`, with signing `keys` oldest first and `areas` storage areas.
    pub(super) fn of(row: &RegistryRow, keys: &[TokenKeyRow], areas: usize) -> Self {
        if !row.takes_tokens() {
            return JobAccess::Off;
        }
        if row.url.is_none() {
            return JobAccess::SetupNeeded("no address bound, so nodes cannot name it");
        }
        let Some(signing) = crate::tokens::signing_key(keys, row) else {
            return JobAccess::SetupNeeded("the registry has not applied a signing key yet");
        };
        if keys
            .last()
            .is_some_and(|k| k.public.kid != signing.public.kid)
        {
            return JobAccess::Updating;
        }
        JobAccess::Configured(areas)
    }

    fn render(&self, h: &mut Html) {
        match self {
            JobAccess::Off => {
                h.raw("<span class=\"sub\">off</span>");
            }
            JobAccess::SetupNeeded(why) => {
                h.raw("<span class=\"badge warn\">Setup needed</span><div class=\"sub\">")
                    .text(why)
                    .raw("</div>");
            }
            JobAccess::Updating => {
                h.raw("<span class=\"badge busy\">Updating signing keys</span>")
                    .raw("<div class=\"sub\">the current key still works</div>");
            }
            JobAccess::Configured(n) => {
                h.raw("<span class=\"badge ok\">Configured</span><div class=\"sub\">")
                    .text(format!(
                        "{n} storage area{}",
                        if *n == 1 { "" } else { "s" }
                    ))
                    .raw("</div>");
            }
        }
    }
}

/// `/registries`: each registry's name and address, version, whether it is connected,
/// whether jobs get access to it, and its free storage. Mode and ID are on its page.
pub(super) async fn list(auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let hub = ui.hub.clone();
    let (views, access) = blocking(move || {
        let views = ops::views(&hub)?;
        let keys = hub.db.token_keys()?;
        let mut access = Vec::with_capacity(views.len());
        for v in &views {
            access.push(JobAccess::of(
                &v.row,
                &keys,
                hub.db.namespaces(&v.id)?.len(),
            ));
        }
        Ok::<_, anyhow::Error>((views, access))
    })
    .await?;
    let now = crate::now_secs();
    let mut main = Html::new();
    main.raw("<h1>Storage</h1>");
    super::subjects::link(&mut main);
    if !views.is_empty() {
        main.raw("<p class=\"sub\">The <a href=\"")
            .text(super::utilization::Board::Storage.href(super::usage::Range::Hour))
            .raw("\">storage dashboard</a> charts their free space, stored blobs and load ")
            .raw("over time.</p>");
    }
    if views.is_empty() {
        main.raw("<p class=\"empty\">No registry has enrolled yet. To enroll one, an operator ")
            .raw("issues a registry token below, or with <code>vk-hub token create --kind ")
            .raw("registry</code>. Then run <code>vk-registry join</code> with the token on the ")
            .raw("registry's host.</p>");
    } else {
        main.raw("<table class=\"grid\"><thead><tr>");
        header_cells(
            &mut main,
            &[
                "REGISTRY",
                "VERSION",
                "CONNECTION",
                "JOB ACCESS",
                "FREE STORAGE",
            ],
        );
        main.raw("</tr></thead><tbody>");
        for (r, access) in views.iter().zip(&access) {
            main.raw("<tr class=\"")
                .raw(if r.connected { "up" } else { "down" })
                .raw("\"><td><a href=\"")
                .raw(DETAIL_PREFIX)
                .text(&r.id)
                .raw("\">")
                .node(&r.row.hostname)
                .raw("</a><div class=\"sub\">");
            match &r.row.url {
                Some(url) => main.text(url),
                None => main.raw("no address"),
            };
            main.raw("</div></td><td>");
            match r.row.inventory.as_ref().map(|i| i.version.trim()) {
                Some(v) if !v.is_empty() => main.node(v),
                _ => main.raw("-"),
            };
            main.raw("</td><td>");
            if r.connected {
                main.raw("<span class=\"badge ok\">Online</span>");
            } else {
                main.raw("<span class=\"badge bad\">Offline</span><div class=\"sub\">");
                match r.row.last_seen {
                    Some(t) => {
                        main.raw("last seen ");
                        pages::time(&mut main, t, &super::fleet::age(now, t));
                    }
                    None => {
                        main.raw("never seen");
                    }
                }
                main.raw("</div>");
            }
            main.raw("</td><td>");
            access.render(&mut main);
            main.raw("</td><td>");
            main.text(ops::free(r));
            main.raw("</td></tr>");
        }
        main.raw("</tbody></table>");
        for r in &views {
            for note in ops::notes(r) {
                main.raw("<p class=\"sub\">").node(&note).raw("</p>");
            }
        }
    }
    if auth.session.role >= Role::Operator {
        main.raw("<section><h2>Enroll a registry</h2><form method=\"post\" action=\"")
            .raw(super::fleet::TOKEN_PATH)
            .raw("\">");
        pages::csrf_field(&mut main, auth);
        main.raw("<input type=\"hidden\" name=\"kind\" value=\"registry\">")
            .raw("<input type=\"hidden\" name=\"ttl\" value=\"3600\">")
            .raw("<button class=\"primary\">Issue a registry token, valid an hour</button>")
            .raw("</form><p class=\"sub\">The token works once. The registry redeems it with ")
            .raw("<code>vk-registry join</code>. Joining leaves the registry's database, keys ")
            .raw("and UI as they are. The registry keeps serving as before, whether or not the ")
            .raw("hub is reachable.</p>")
            .raw("</section>");
    }
    Ok(page(super::fleet::layout("Storage", PATH, auth, &main)))
}

/// A registry page's views: `/registry/<id>`, `?tab=usage`, `?tab=access` and
/// `?tab=settings`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    /// What it reports, what the hub asks of it, its store's usage and commands.
    Overview,
    /// Its host's CPU, memory, store disk and network over a range.
    Usage,
    /// Its storage areas: who may read, publish and coordinate builds there.
    Access,
    /// Its address and signing keys.
    Settings,
}

impl Tab {
    const ALL: [(Tab, &'static str, &'static str); 4] = [
        (Tab::Overview, "", "Overview"),
        (Tab::Usage, "?tab=usage", "Usage"),
        (Tab::Access, "?tab=access", "Job access"),
        (Tab::Settings, "?tab=settings", "Settings"),
    ];

    fn of(query: &[(String, String)]) -> Self {
        match field(query, "tab") {
            Some("usage") => Tab::Usage,
            Some("access") => Tab::Access,
            Some("settings") => Tab::Settings,
            _ => Tab::Overview,
        }
    }
}

/// Render the registry hostname and tabs, marking `here` as current.
pub(super) fn heading(h: &mut Html, id: &str, hostname: &str, here: Tab) {
    h.raw("<h1>").node(hostname).raw("</h1>");
    h.raw("<nav class=\"tabs\" aria-label=\"Registry views\">");
    for (t, suffix, label) in Tab::ALL {
        h.raw("<a href=\"")
            .raw(DETAIL_PREFIX)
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

/// `/registry/<id>[?tab=…]`.
pub(super) async fn detail(
    id: &str,
    query: Option<&str>,
    auth: &Auth,
    ui: &Ui,
) -> Result<Response<Body>> {
    let query = super::decode_form(query.unwrap_or("").as_bytes());
    let tab = Tab::of(&query);
    if tab == Tab::Usage {
        return usage_tab(id, &query, auth, ui).await;
    }
    let hub = ui.hub.clone();
    let wanted = id.to_string();
    let Some((view, commands, namespaces, keys, instances, releases, nodes)) =
        blocking(move || {
            let Some((view, commands)) = ops::detail(&hub, &wanted)? else {
                return Ok(None);
            };
            let namespaces = hub.db.namespaces(&wanted)?;
            let keys = hub.db.token_keys()?;
            let instances = hub.db.gitlab_instances()?;
            let releases = hub.db.releases()?;
            // Only rules naming one node need its hostname.
            let nodes = if namespaces
                .iter()
                .flat_map(|n| &n.node_grants)
                .any(|g| matches!(g.nodes, crate::store::Nodes::One(_)))
            {
                hub.db.node_names()?
            } else {
                Vec::new()
            };
            Ok::<_, anyhow::Error>(Some((
                view, commands, namespaces, keys, instances, releases, nodes,
            )))
        })
        .await?
    else {
        return Ok(message(StatusCode::NOT_FOUND, "There is no such registry."));
    };
    let now = crate::now_secs();
    let mut main = Html::new();
    heading(&mut main, &view.id, &view.row.hostname, tab);
    match tab {
        Tab::Overview => {
            status(&mut main, &view, now);
            steering(&mut main, &view, &releases, auth);
            usage(&mut main, &view, &namespaces, auth);
            commands_table(&mut main, &view, &commands, now);
        }
        Tab::Access => {
            super::subjects::link(&mut main);
            let operator = (auth.session.role >= Role::Operator).then_some(auth);
            access(
                &mut main,
                &view,
                &namespaces,
                instances.as_deref(),
                &nodes,
                operator.map(|auth| (auth, super::areas::Asked::of(&query))),
            );
        }
        Tab::Settings => settings(&mut main, &view, &namespaces, &keys, now),
        Tab::Usage => {}
    }
    let here = format!("{DETAIL_PREFIX}{id}");
    Ok(page(super::fleet::layout(
        &view.row.hostname,
        &here,
        auth,
        &main,
    )))
}

/// `/registry/<id>?tab=usage[&range=…]`: its host's usage, followed live.
async fn usage_tab(
    id: &str,
    query: &[(String, String)],
    auth: &Auth,
    ui: &Ui,
) -> Result<Response<Body>> {
    let range = Range::of(field(query, "range")).unwrap_or(Range::Hour);
    let hub = ui.hub.clone();
    let wanted = id.to_string();
    let read = blocking(move || {
        let Some(row) = hub.db.registry(&wanted)? else {
            return anyhow::Ok(None);
        };
        let view = View::read(&hub, &Source::registry(&wanted), range)?;
        anyhow::Ok(Some((row, view)))
    })
    .await?;
    let Some((row, view)) = read else {
        return Ok(message(StatusCode::NOT_FOUND, "There is no such registry."));
    };
    let here = format!("{DETAIL_PREFIX}{id}");
    let mut main = Html::new();
    heading(&mut main, id, &row.hostname, Tab::Usage);
    super::usage::ranges(&mut main, &here, view.range());
    main.raw("<div id=\"detail\" hx-ext=\"sse\" sse-connect=\"/events/")
        .text(EVENT)
        .raw("/")
        .text(id)
        .raw("?")
        .text(super::usage::query(view.range()))
        .raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\" sse-close=\"close\">")
        .html(&usage_detail(&row, &view))
        .raw("</div>");
    Ok(page(super::fleet::layout(
        &row.hostname,
        &here,
        auth,
        &main,
    )))
}

/// The event a registry's *Usage* tab follows, `/events/registry/<id>?<range's query>`.
pub(super) const EVENT: &str = "registry";

/// Extract the registry ID from a `registry/<id>` event path.
pub(super) fn event_id(event: &str) -> Option<&str> {
    event
        .strip_prefix(EVENT)?
        .strip_prefix('/')
        .filter(|id| vk_hub_proto::valid_id(id))
}

/// Registry `id`'s *Usage* tab fragment over `range`, or the line saying it has gone.
pub(super) fn render_usage(hub: &crate::server::Hub, id: &str, range: Range) -> Result<String> {
    Ok(match hub.db.registry(id)? {
        Some(row) => {
            let view = View::read(hub, &Source::registry(id), range)?;
            usage_detail(&row, &view).into_string()
        }
        None => "<p class=\"empty\">This registry has been removed from the hub.</p>".to_string(),
    })
}

/// A registry's *Usage* tab below its name, tabs and ranges.
fn usage_detail(row: &RegistryRow, view: &View) -> Html {
    let mut h = Html::new();
    view.section(&mut h, &Host::registry(row.inventory.as_ref()));
    h
}

/// The Job access tab: the registry's storage areas, those the hub keeps for CI folded away,
/// and what keeps jobs from getting access, when something does; access rules name their GitLab
/// instance by the hub's `instances` ([`super::access::who`]) and their nodes by `nodes`, (ID,
/// hostname). Operators can add an area or use `edit` to change or remove a non-CI area.
fn access(
    h: &mut Html,
    v: &RegistryView,
    namespaces: &[NamespaceRow],
    instances: Instances<&str>,
    nodes: &[(String, String)],
    operator: Option<(&Auth, super::areas::Asked)>,
) {
    if !v.row.takes_tokens() {
        h.raw("<p class=\"callout\">Jobs get no access here, because the registry does not take ")
            .raw("the hub's tokens. To turn access on, set <code>[hub] tokens = true</code> in ")
            .raw("the registry's config.</p>");
    }
    let cleanup = namespaces.iter().any(|n| n.retention_hours.is_some());
    // Only a registry that reported its inventory says what its `[hub] allow` lists.
    let lacks_gc = v.row.inventory.as_ref().is_some_and(|i| {
        !i.allow
            .iter()
            .any(|a| a == vk_hub_proto::registry::ALLOW_GC)
    });
    let refused = v.row.report.as_ref().is_some_and(|r| {
        r.refused
            .iter()
            .any(|f| f == vk_hub_proto::registry::REFUSED_PREFIX_RETENTION)
    });
    if cleanup && lacks_gc {
        h.raw("<p class=\"callout warn\"><strong>Cleanup windows set here are not applied on ")
            .raw("this registry.</strong> Its <code>[hub] allow</code> does not list ")
            .raw("<code>gc</code>, so only its config's windows count. Add <code>gc</code> there, ")
            .raw("or set <code>[[gc.prefix]]</code> in the registry's config.</p>");
    } else if refused {
        h.raw("<p class=\"callout warn\"><strong>Cleanup after inactivity is not applied.")
            .raw("</strong> The registry refused a cleanup window that was shorter than its ")
            .raw("floor, or invalid. For a shorter window, set <code>[[gc.prefix]]</code> in the ")
            .raw("registry's own config.</p>");
    }
    let areas: Vec<_> = namespaces
        .iter()
        .map(|ns| super::access::area(ns, instances, nodes))
        .collect();
    let (managed, own): (Vec<_>, Vec<_>) = areas.iter().partition(|a| a.managed);
    h.raw("<section><h2>Storage areas</h2><p class=\"sub\">Each is a part of the registry. ")
        .raw("Jobs and nodes get access only where an access rule allows it.</p>");
    let context = Tables {
        v,
        namespaces,
        operator: operator.as_ref().map(|(auth, _)| *auth),
    };
    if own.is_empty() {
        h.raw("<p class=\"empty\">None besides the ones kept for CI. ")
            .raw("An operator adds one here, or with <code>vk-hub namespaces add</code>.</p>");
    } else {
        areas_table(h, &own, &context, false);
    }
    if !managed.is_empty() {
        h.raw("<details class=\"fold\"><summary>Managed by CI <span class=\"sub\">· CI caches, ")
            .raw("per-pipeline storage and build caches</span></summary>");
        areas_table(h, &managed, &context, true);
        h.raw("<p class=\"sub\">Use <code>vk-hub namespaces add</code> to set a CI area or ")
            .raw("<code>vk-hub namespaces remove</code> to remove it.</p>")
            .raw("</details>");
    }
    if let Some((auth, asked)) = operator {
        super::areas::forms(h, v, namespaces, auth, &asked);
    }
    h.raw("</section><p><a href=\"/audit?category=all&amp;node=")
        .text(&v.id)
        .raw("\">Access history in the audit log</a></p>");
}

/// Registry context for the storage-area tables.
struct Tables<'a> {
    v: &'a RegistryView,
    /// The registry's areas as stored.
    namespaces: &'a [NamespaceRow],
    /// The operator who may change them.
    operator: Option<&'a Auth>,
}

/// Both tables show cleanup. Only non-CI rows show flat stores and offer operators an edit link.
fn areas_table(h: &mut Html, areas: &[&super::access::Area], t: &Tables, managed: bool) {
    h.raw("<div class=\"scroll\"><table class=\"grid\"><thead><tr>");
    if managed {
        header_cells(h, &["AREA", "WHO CAN READ", "WHO CAN PUBLISH", "CLEANUP"]);
    } else {
        header_cells(
            h,
            &[
                "AREA",
                "WHO CAN READ",
                "WHO CAN PUBLISH",
                "CLEANUP",
                "FLAT STORE",
            ],
        );
    }
    h.raw("</tr></thead><tbody>");
    for a in areas {
        let ns = t.namespaces.iter().find(|n| n.name == a.name);
        let editable = t.operator.filter(|_| !managed).map(|_| t.v.id.as_str());
        h.raw("<tr><td><strong>")
            .text(&a.label)
            .raw("</strong><div class=\"sub\"><code>")
            .text(&a.path)
            .raw("</code></div>");
        if let Some(id) = editable {
            h.raw("<div class=\"sub\"><a href=\"")
                .raw(DETAIL_PREFIX)
                .text(id)
                .raw("?tab=access&amp;edit=")
                .text(super::jobs::percent_encode(&a.name))
                .raw("#area\">Edit</a></div>");
        }
        if !a.isolated.is_empty() {
            h.raw("<div class=\"sub\">Kept apart for refs matching ")
                .text(a.isolated.join(" "))
                .raw("</div>");
        }
        if !managed && let Some(ns) = ns {
            super::areas::reached(h, t.v, ns);
        }
        h.raw("</td><td>");
        lines(h, &a.readers);
        h.raw("</td><td>");
        lines(h, &a.publishers);
        h.raw("</td><td>");
        if let Some(ns) = ns {
            super::areas::cleanup_cell(h, &t.v.row, ns);
        }
        if !managed {
            h.raw("</td><td>");
            if let Some(ns) = ns {
                super::areas::flat_cell(h, t.v, ns, t.namespaces, t.operator);
            }
        }
        h.raw("</td></tr>");
    }
    h.raw("</tbody></table></div>");
}

fn lines(h: &mut Html, lines: &[String]) {
    if lines.is_empty() {
        h.raw("<span class=\"sub\">nobody</span>");
    }
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            h.raw("<br>");
        }
        h.text(l);
    }
}

/// The Settings tab: the address the registry is bound to, and the signing keys it holds.
fn settings(
    h: &mut Html,
    v: &RegistryView,
    namespaces: &[NamespaceRow],
    keys: &[TokenKeyRow],
    now: u64,
) {
    section(h, "Address");
    match &v.row.url {
        Some(url) => kv(h, "Bound to", url),
        None => kv(
            h,
            "Bound to",
            "none, so nodes cannot name it and their jobs get no access",
        ),
    }
    if let Some(Err(why)) = crate::store::registry_table(&v.row, namespaces) {
        kv(
            h,
            "Nodes",
            &format!("not sent to nodes, which would refuse it: {why}"),
        );
    }
    end_section(h);
    h.raw("<section><h2>Signing keys</h2>");
    if !v.row.takes_tokens() {
        h.raw("<p class=\"empty\">The registry does not take the hub's tokens.</p></section>");
        return;
    }
    let applied = v.row.applied();
    let signing = crate::tokens::signing_key(keys, &v.row);
    h.raw("<table class=\"grid\"><thead><tr>");
    header_cells(h, &["KEY", "STATE HERE"]);
    h.raw("</tr></thead><tbody>");
    for k in keys.iter().rev() {
        let Some(first) = v.row.key_generations.get(&k.public.kid) else {
            continue;
        };
        h.raw("<tr><td><code>")
            .text(k.public.kid.get(..12).unwrap_or(&k.public.kid))
            .raw("</code></td><td>");
        if signing.is_some_and(|s| s.public.kid == k.public.kid) {
            h.raw("<span class=\"badge ok\">Signs its tokens</span>");
        } else if *first > applied {
            h.raw("<span class=\"badge busy\">Sent, not applied yet</span>");
        } else if let Some(at) = k.superseded_at {
            h.raw("Replaced ");
            pages::time(h, at, &super::fleet::age(now, at));
            h.raw("; kept while tokens it signed may be live");
        } else {
            h.raw("Applied");
        }
        h.raw("</td></tr>");
    }
    h.raw("</tbody></table><p class=\"sub\">")
        .text(format!("Applied generation {applied}"))
        .raw(". <code>vk-hub token-keys rotate</code> replaces the signing key.</p></section>");
}

fn status(h: &mut Html, v: &RegistryView, now: u64) {
    h.raw("<p class=\"sub\"><code>")
        .text(&v.id)
        .raw("</code> · ")
        .raw(if v.connected {
            "connected"
        } else {
            "unreachable"
        })
        .raw(" · last seen ");
    match v.row.last_seen {
        Some(t) => {
            pages::time(h, t, &super::fleet::age(now, t));
        }
        None => {
            h.raw("never");
        }
    }
    h.raw("</p>");
    section(h, "Registry");
    match &v.row.inventory {
        None => kv(h, "Inventory", "not reported yet"),
        Some(i) => {
            kv_node(h, "Version", &i.version);
            kv_node(h, "Mode", &i.mode);
            kv_node(
                h,
                "Listens on",
                &format!("{}{}", i.listen, if i.tls { " (TLS)" } else { "" }),
            );
            kv_node(h, "Store", &i.store);
            let size = pages::bytes(i.store_size_bytes);
            kv(
                h,
                "Store size",
                &match v.row.heartbeat.as_ref().map(|hb| hb.store_free()) {
                    Some(Some(free)) => format!("{} free of {size}", pages::bytes(free)),
                    Some(None) => format!("{size}, free space unknown"),
                    None => size,
                },
            );
            kv(h, "S3 (sccache)", if i.s3 { "on" } else { "off" });
            kv_node(
                h,
                "The hub may",
                &if i.allow.is_empty() {
                    "only watch ([hub] allow is empty)".to_string()
                } else {
                    i.allow.join(", ")
                },
            );
            kv(
                h,
                "Updates",
                if i.requires_signed {
                    "signed by one of its own keys only"
                } else {
                    "unsigned accepted"
                },
            );
            kv_node(h, "Config hash", &i.config_hash);
        }
    }
    if let Some(hb) = &v.row.heartbeat {
        kv(
            h,
            "Connections",
            &format!("{} of {}", hb.connections, hb.max_connections),
        );
        kv(h, "Uploads in progress", &hb.uploads.to_string());
        kv(h, "Locks held", &hb.locks.to_string());
    }
    end_section(h);
}

fn steering(h: &mut Html, v: &RegistryView, releases: &[Release], auth: &Auth) {
    let report = v.row.report.as_ref();
    let desired = v.row.desired.as_ref();
    let refused = report.map(|r| r.refused.as_slice()).unwrap_or_default();
    let flat_refused = report
        .map(|r| r.flat_refused.as_slice())
        .unwrap_or_default();
    if desired.is_some() || !refused.is_empty() || !flat_refused.is_empty() {
        section(h, "Hub requests");
        if !refused.is_empty() {
            kv_node(h, "Refused", &refused.join(", "));
        }
        if !flat_refused.is_empty() {
            kv_node(
                h,
                "Flat store requests refused",
                &format!(
                    "{} (overlap with [[flat]], missing flat in [hub] allow, an invalid list, \
                     or a store that could not open)",
                    flat_refused.join(", ")
                ),
            );
        }
        if let Some(d) = desired {
            let applied = report.and_then(|r| r.applied);
            kv(
                h,
                "Requests",
                &format!(
                    "{} made, {} applied",
                    d.generation,
                    applied.map_or("none".to_string(), |a| a.to_string())
                ),
            );
        }
        end_section(h);
    }
    let operator = (auth.session.role >= Role::Operator).then_some(auth);
    let c = Controls {
        v,
        auth: operator,
        path: format!("{DETAIL_PREFIX}{}/action", v.id),
    };
    h.raw("<section class=\"steer\"><h2>Controls</h2><div class=\"groups\">");
    c.writes(h);
    c.gc(h);
    c.flat(h);
    h.raw("<div class=\"group\"><h3>Version</h3><div class=\"version\"><span class=\"now\">");
    match v.row.inventory.as_ref().map(|i| i.version.trim()) {
        Some(version) if !version.is_empty() => {
            h.raw("Runs ").node(version);
        }
        _ => {
            h.raw("Not reported yet");
        }
    }
    h.raw("</span>");
    if let Some(auth) = operator {
        updates::form(h, &KIND, &peer(v.clone(), None), releases, Some(&auth.csrf));
    }
    h.raw("</div>");
    if let Some(u) = report.and_then(|r| r.update.as_ref()) {
        let mut text = format!(
            "Update to {}: {}",
            u.version,
            crate::store::update_phase_name(u.phase)
        );
        if let Some(m) = &u.message {
            text.push_str(&format!(": {m}"));
        }
        h.raw("<p class=\"sub\">").node(&text).raw("</p>");
    }
    h.raw("<p class=\"sub\"><a href=\"/updates\">Updates</a> lists every registry's version.</p>")
        .raw("</div></div></section>");
}

/// Registry Overview controls. Only operators get forms that post to the action path.
struct Controls<'a> {
    v: &'a RegistryView,
    auth: Option<&'a Auth>,
    path: String,
}

impl Controls<'_> {
    fn form(&self, h: &mut Html, op: &str, fields: &Html, label: &str, does: &str) {
        let Some(auth) = self.auth else {
            return;
        };
        h.raw("<form class=\"act\" method=\"post\" action=\"")
            .text(&self.path)
            .raw("\">");
        pages::csrf_field(h, auth);
        h.raw("<input type=\"hidden\" name=\"op\" value=\"")
            .text(op)
            .raw("\">")
            .html(fields)
            .raw("<button>")
            .text(label)
            .raw("</button>");
        if !does.is_empty() {
            h.raw("<span class=\"does\">").text(does).raw("</span>");
        }
        h.raw("</form>");
    }

    /// Flag settings missing from the registry's reported `[hub] allow` list.
    fn allowed(&self, h: &mut Html, value: &str) {
        if self
            .v
            .row
            .inventory
            .as_ref()
            .is_some_and(|i| !i.allow.iter().any(|a| a == value))
        {
            h.raw("<p class=\"sub\">The registry's <code>[hub] allow</code> doesn't list <code>")
                .text(value)
                .raw("</code>.</p>");
        }
    }

    fn writes(&self, h: &mut Html) {
        let row = &self.v.row;
        // Offer the opposite of the requested mode, even while pending. Fall back to the
        // reported mode when the hub has no request.
        let asked = row.desired.as_ref().and_then(|d| d.read_only);
        let read_only = asked.unwrap_or(row.report.as_ref().is_some_and(|r| r.read_only));
        h.raw("<div class=\"group\"><h3>Writes</h3><p class=\"now\">")
            .text(writes_state(row))
            .raw("</p>");
        let none = Html::new();
        if read_only {
            self.form(
                h,
                "writable",
                &none,
                "Make writable",
                "Accept pushes again.",
            );
        } else {
            self.form(
                h,
                "read-only",
                &none,
                "Make read-only",
                "Refuse pushes, uploads and deletions. Reads remain available.",
            );
        }
        self.allowed(h, vk_hub_proto::registry::ALLOW_READ_ONLY);
        h.raw("</div>");
    }

    fn gc(&self, h: &mut Html) {
        let row = &self.v.row;
        let asked = row.desired.as_ref().and_then(|d| d.gc);
        h.raw("<div class=\"group\"><h3>Garbage collection</h3><h4>Schedule</h4>");
        gc_state(h, row);
        if self.auth.is_some() {
            // Use the largest exact unit so editing retention or grace preserves the interval.
            let (every, unit) = match asked.map(|gc| gc.every_secs) {
                None => (24, "hours"),
                Some(s) if s.is_multiple_of(3600) => (s / 3600, "hours"),
                Some(s) if s.is_multiple_of(60) => (s / 60, "minutes"),
                Some(s) => (s, "seconds"),
            };
            let units: &[&str] = match unit {
                "seconds" => &["hours", "minutes", "seconds"],
                _ => &["hours", "minutes"],
            };
            let (retention, grace) = asked
                .map_or((ops::GC_RETENTION_DAYS, ops::GC_GRACE_DAYS), |gc| {
                    (gc.retention_days, gc.grace_days)
                });
            let mut fields = Html::new();
            fields
                // The 10-minute floor depends on the unit chosen, so the handler checks it.
                .raw("<label>Run every <input type=\"number\" name=\"every\" min=\"1\" ")
                .raw("value=\"")
                .text(every.to_string())
                .raw("\"> <select name=\"every_unit\">");
            for u in units {
                fields
                    .raw("<option value=\"")
                    .raw(u)
                    .raw(if *u == unit { "\" selected>" } else { "\">" })
                    .raw(u)
                    .raw("</option>");
            }
            fields
                .raw("</select></label>")
                .html(&windows(retention, grace));
            h.raw("<details class=\"change\"><summary class=\"button\">")
                .raw(if asked.is_some() {
                    "Change"
                } else {
                    "Schedule"
                })
                .raw("</summary>");
            self.form(h, "gc-schedule", &fields, "Save the schedule", "");
            h.raw("</details>");
            if asked.is_some() {
                self.form(
                    h,
                    "gc-off",
                    &Html::new(),
                    "Stop",
                    "Stop scheduled gc. One-off runs stay available.",
                );
            }
        }
        if let Some(gc) = row.report.as_ref().and_then(|r| r.last_gc.as_ref()) {
            h.raw("<p class=\"sub\">Last run: ")
                .node(&last_gc_text(gc))
                .raw("</p>");
        }
        if self.auth.is_some() {
            h.raw("<h4>Run once now</h4>");
            let mut fields = windows(ops::GC_RETENTION_DAYS, ops::GC_GRACE_DAYS);
            fields.raw(
                "<label><input type=\"checkbox\" name=\"dry_run\" value=\"1\"> Dry run: only \
                 show what gc would remove</label>",
            );
            self.form(h, "gc-now", &fields, "Run now", "");
        }
        self.allowed(h, vk_hub_proto::registry::ALLOW_GC);
        h.raw("</div>");
    }

    fn flat(&self, h: &mut Html) {
        let v = self.v;
        let bound = (v.row.desired.as_ref())
            .and_then(|d| d.flat.as_deref())
            .unwrap_or_default();
        h.raw("<div class=\"group\"><h3>Flat stores</h3><p class=\"sub\">A flat store keeps ")
            .raw("files under <code>files/&lt;prefix&gt;</code>. When the store exceeds its size ")
            .raw("cap, the least recently used files are removed first.</p>");
        let report = v.row.report.as_ref();
        let pending = pending(&v.row);
        // A refusal belongs to the last applied request.
        let refused = (report.filter(|_| !pending))
            .map(|r| r.flat_refused.as_slice())
            .unwrap_or_default();
        // Without a hub request, any usage sample qualifies.
        let generation = v.row.desired.as_ref().map(|d| d.generation);
        let current = (v.row.usage.as_ref())
            .filter(|u| generation.is_none_or(|g| u.applied.is_some_and(|a| a >= g)));
        // Saving a request can precede binding. Confirm the hub binding and every requested
        // setting against a count started after the save.
        let active = |s: &FlatSetting| {
            current.is_some_and(|u| {
                (u.flat.iter()).any(|f| {
                    f.prefix == s.prefix
                        && f.config == Some(false)
                        && f.cap == s.cap
                        && f.evict_to_percent
                            == Some(s.evict_to_percent.unwrap_or(DEFAULT_EVICT_TO_PERCENT))
                        && f.durable == Some(s.durable.unwrap_or(false))
                })
            })
        };
        let counted: Vec<&vk_hub_proto::registry::FlatUsage> =
            (v.row.usage.as_ref()).map_or(Vec::new(), |u| u.flat.iter().collect());
        let others: Vec<&vk_hub_proto::registry::FlatUsage> = (counted.into_iter())
            .filter(|f| !bound.iter().any(|s| s.prefix == f.prefix))
            .collect();
        // An invalid list or a store that fails to open preserves the previous bindings.
        // A config overlap rejects only that prefix. An incomplete count can hide the
        // overlapping config store, leaving the reason for refusal unknown.
        let own = |prefix: &str| {
            (v.row.usage.as_ref()).is_some_and(|u| {
                (u.flat.iter()).any(|f| {
                    f.config == Some(true)
                        && vk_hub_proto::registry::flat_prefixes_overlap(&f.prefix, prefix)
                })
            })
        };
        let unexplained = v.row.takes_flat() && refused.iter().any(|p| !own(p));
        let complete = (v.row.usage.as_ref()).is_some_and(|u| u.flat_complete());
        let kept = unexplained && complete;
        if bound.is_empty() {
            h.raw("<p class=\"now\">No flat stores requested by the hub</p>");
        }
        if !bound.is_empty() || !others.is_empty() {
            h.raw("<ul class=\"bound\">");
            for s in bound {
                h.raw("<li><code>files/")
                    .node(&s.prefix)
                    .raw("</code> ")
                    .raw(if refused.contains(&s.prefix) {
                        "<span class=\"badge bad\">Refused</span>"
                    } else if active(s) {
                        "<span class=\"badge ok\">Active</span>"
                    } else if pending {
                        "<span class=\"badge busy\">Not applied yet</span>"
                    } else {
                        "<span class=\"badge ok\">Applied</span>"
                    })
                    .raw(" <span class=\"sub\">")
                    .text(flat_text(s))
                    .raw("</span>");
                let mut prefix = Html::new();
                prefix
                    .raw("<input type=\"hidden\" name=\"prefix\" value=\"")
                    .text(&s.prefix)
                    .raw("\">");
                self.form(h, "flat-remove", &prefix, "Unbind", "");
                h.raw("</li>");
            }
            for f in others {
                h.raw("<li><code>files/").node(&f.prefix).raw("</code> ");
                if f.config == Some(true) {
                    h.raw("<span class=\"badge ok\">Active</span> <span class=\"sub\">")
                        .raw("set in the registry's config</span>");
                } else if f.config.is_none() {
                    // An older registry does not say who bound it.
                    h.raw("<span class=\"sub\">bound on the registry</span>");
                } else if kept {
                    h.raw("<span class=\"badge bad\">Still bound</span> <span class=\"sub\">")
                        .raw("from an earlier request; the registry couldn't apply the ")
                        .raw("latest</span>");
                } else if !unexplained && current.is_none() {
                    h.raw("<span class=\"sub\">counted before the registry applied the ")
                        .raw("hub's latest change</span>");
                } else if !unexplained {
                    // A count since the latest change says the store was bound then, not why.
                    h.raw("<span class=\"sub\">bound at the registry's last count</span>");
                }
                h.raw("</li>");
            }
            h.raw("</ul>");
        }
        if self.auth.is_some() {
            let mut fields = Html::new();
            fields
                .raw("<label>Prefix files/<input name=\"prefix\" size=\"12\" required></label>")
                .raw("<label>Size cap <input name=\"cap\" size=\"6\" placeholder=\"50G\" ")
                .raw("required></label><label>Evict down to <input type=\"number\" ")
                .raw("name=\"evict_to_percent\" min=\"0\" max=\"100\" value=\"90\"> % of ")
                .raw("the cap</label><label><input type=\"checkbox\" name=\"durable\" ")
                .raw("value=\"1\"> Durable: on disk before a write is confirmed</label>");
            h.raw("<details class=\"change\"><summary class=\"button\">Bind a store</summary>");
            self.form(h, "flat-set", &fields, "Bind", "");
            h.raw("</details><p class=\"sub\">Bind a store from a non-CI storage area's row on ")
                .raw("<a href=\"")
                .raw(DETAIL_PREFIX)
                .text(&v.id)
                .raw("?tab=access\">Job access</a>.</p>");
        }
        self.allowed(h, vk_hub_proto::registry::ALLOW_FLAT);
        h.raw("</div>");
    }
}

/// The shortest interval between scheduled gc runs the hub asks for, in seconds.
const GC_EVERY_MIN: u64 = 600;

/// GC retention and grace periods in days.
fn windows(retention: u64, grace: u64) -> Html {
    let mut h = Html::new();
    h.raw("<label>Remove tags unused for <input type=\"number\" name=\"retention_days\" ")
        .raw("min=\"1\" value=\"")
        .text(retention.to_string())
        .raw("\"> days</label><label>Free unused data after <input type=\"number\" ")
        .raw("name=\"grace_days\" min=\"1\" value=\"")
        .text(grace.to_string())
        .raw("\"> days</label>");
    h
}

/// Whether the registry has yet to apply the hub's latest desired state.
fn pending(row: &RegistryRow) -> bool {
    let applied = row.report.as_ref().and_then(|r| r.applied);
    row.desired
        .as_ref()
        .is_some_and(|d| applied.is_none_or(|a| a < d.generation))
}

/// Compare the reported write mode with the hub's request. Writable is the default.
fn writes_state(row: &RegistryRow) -> String {
    let asked = row.desired.as_ref().and_then(|d| d.read_only);
    let mode = |read_only: bool| if read_only { "read-only" } else { "writable" };
    let Some(r) = &row.report else {
        return match asked {
            Some(a) => format!("Not reported yet. The hub asked for {}.", mode(a)),
            None => "Not reported yet".to_string(),
        };
    };
    let now = if r.read_only { "Read-only" } else { "Writable" };
    let wanted = asked == Some(true);
    if pending(row) {
        // A pending request cannot explain the reported mode.
        return match asked {
            Some(_) if wanted != r.read_only => format!(
                "{now}. The hub asked for {}; the registry hasn't applied it yet.",
                mode(wanted)
            ),
            _ => now.to_string(),
        };
    }
    if (r.refused.iter()).any(|f| f == vk_hub_proto::registry::ALLOW_READ_ONLY) {
        return format!("{now}. The registry refused the hub's request for read-only.");
    }
    match asked {
        Some(a) if a == r.read_only => format!("{now}, set from the hub"),
        None if !r.read_only => now.to_string(),
        _ => format!("{now}, though the hub asked for {}", mode(wanted)),
    }
}

/// The gc schedule the registry reports running, and how it relates to the hub's request.
fn gc_state(h: &mut Html, row: &RegistryRow) {
    let asked = row.desired.as_ref().and_then(|d| d.gc);
    h.raw("<p class=\"now\">");
    let Some(r) = &row.report else {
        h.raw("Not reported yet</p>");
        if let Some(gc) = asked {
            h.raw("<p class=\"sub\">The hub asked for: ")
                .text(policy_text(gc))
                .raw("</p>");
        }
        return;
    };
    match r.gc {
        Some(gc) => h.text(policy_text(gc)),
        None => h.raw("Not scheduled from the hub"),
    };
    h.raw("</p>");
    if asked == r.gc {
        return;
    }
    let refused = (r.refused.iter()).any(|f| f == vk_hub_proto::registry::ALLOW_GC);
    if pending(row) {
        h.raw("<p class=\"sub\">The registry hasn't applied the requested schedule yet.");
    } else if refused {
        h.raw("<p class=\"sub\">The registry refused the requested schedule. Its ")
            .raw("<code>[hub] allow</code> doesn't list <code>gc</code>, or the schedule is ")
            .raw("outside its config's limits.");
    } else {
        h.raw("<p class=\"sub\">The schedule shown differs from what the hub asked.");
    }
    match asked {
        Some(gc) => h
            .raw(" The hub asked for: ")
            .text(policy_text(gc))
            .raw(".</p>"),
        None => h.raw(" The hub requested no schedule.</p>"),
    };
}

/// The GC outcome, time and triggering command or schedule.
fn last_gc_text(gc: &vk_hub_proto::registry::GcRun) -> String {
    let mut text = match &gc.error {
        Some(e) => format!("failed: {e}"),
        None => format!(
            "{}{} tags, {} manifests and {} blobs dropped, {} freed",
            if gc.dry_run { "dry run: " } else { "" },
            gc.tags_dropped,
            gc.manifests_dropped,
            gc.blobs_dropped,
            pages::bytes(gc.bytes_freed)
        ),
    };
    match &gc.command {
        Some(c) => text.push_str(&format!(" (at {}, command {c})", crate::utc(gc.at))),
        None => text.push_str(&format!(" (at {}, scheduled)", crate::utc(gc.at))),
    }
    if gc.blobs_leased > 0 {
        text.push_str(&format!(
            "; {} blobs kept because running builds read them",
            gc.blobs_leased
        ));
    }
    text
}

/// Registry updates in [`updates`], using the lookup, checks and command issuance of
/// `vk-hub registries update`.
pub(super) static KIND: updates::Kind = updates::Kind {
    noun: "registry",
    heading: "Registries",
    column: "REGISTRY",
    program: Program::Registry,
    note: "A registry downloads the release from the hub and restarts on it, which drops its \
           open connections. If the release does not come up, the registry rolls back to the \
           binary it ran before, once the registry's supervisor restarts it.",
    question: "Update this registry? The registry restarts on the release, which drops its \
               open connections. If the release does not come up, the registry goes back to the \
               binary it ran before, once its supervisor restarts it.",
    command_ttl: ops::COMMAND_TTL,
    allow: "<code>[hub] allow</code>, which lacks <code>update</code>",
    allow_downgrade: "<code>[hub] allow_downgrade</code>",
    started: updates::sent,
    ops: updates::Ops {
        find: |hub, id| {
            Ok(ops::detail(hub, id)?.map(|(view, commands)| peer(view, last_update(commands))))
        },
        check: |hub, id, release| {
            let row = hub
                .db
                .registry(id)?
                .ok_or_else(|| NotEnrolled(id.to_string()))?;
            ops::check_update(&row, release)
        },
        issue: |hub, actor, id, release, running| {
            ops::update_as_shown(hub, actor, id, release, running).map(|c| c.id)
        },
    },
};

/// The last of `commands` that is an update.
fn last_update(commands: Vec<RegistryCommandRow>) -> Option<RegistryCommandRow> {
    commands
        .into_iter()
        .filter(|c| matches!(c.command.op, Operation::Update { .. }))
        .max_by_key(|c| c.seq)
}

/// Registry `v` as its update shows it, `last` the last update the hub issued it.
fn peer(v: RegistryView, last: Option<RegistryCommandRow>) -> updates::Peer {
    let inventory = v.row.inventory.as_ref();
    updates::Peer {
        page: Some(format!("{DETAIL_PREFIX}{}", v.id)),
        action: format!("{DETAIL_PREFIX}{}/action", v.id),
        hostname: v.row.hostname.clone(),
        version: inventory.map(|i| i.version.clone()),
        connected: v.connected,
        takes_updates: ops::takes_updates(&v.row),
        allows_downgrade: None,
        requires_signed: inventory.is_some_and(|i| i.requires_signed),
        reported: v.row.report.as_ref().and_then(|r| r.update.clone()),
        last: last.and_then(|c| match c.command.op {
            Operation::Update { version, .. } => Some(updates::Issued {
                id: c.command.id,
                version,
                issued_at: c.issued_at,
                expires_at: c.command.expires_at,
                outcome: c.outcome,
            }),
            Operation::Gc { .. }
            | Operation::DeleteRepository { .. }
            | Operation::DeleteRepositories { .. }
            | Operation::DeleteFlat { .. } => None,
        }),
        id: v.id,
    }
}

/// Every registry as `/updates` shows its update, with the last one the hub issued it.
pub(super) fn updatables(hub: &crate::server::Hub) -> Result<Vec<updates::Peer>> {
    ops::views(hub)?
        .into_iter()
        .map(|view| {
            let last = last_update(hub.db.registry_commands(&view.id)?);
            Ok(peer(view, last))
        })
        .collect()
}

/// A redirect to the hub's own `location`.
pub(super) fn see_other(location: &str) -> Response<Body> {
    let mut resp = Response::new(Body::default());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static(PATH)),
    );
    resp
}

fn flat_text(s: &FlatSetting) -> String {
    format!(
        "cap {}, evicts down to {}%{}",
        pages::bytes(s.cap),
        s.evict_to_percent.unwrap_or(DEFAULT_EVICT_TO_PERCENT),
        if s.durable == Some(true) {
            ", durable"
        } else {
            ""
        }
    )
}

fn policy_text(gc: GcPolicy) -> String {
    let days = |n: u64| format!("{n} day{}", if n == 1 { "" } else { "s" });
    let every = match gc.every_secs {
        3600 => "Every hour".to_string(),
        s if s.is_multiple_of(3600) => format!("Every {} hours", s / 3600),
        s if s.is_multiple_of(60) => format!("Every {} minutes", s / 60),
        s => format!(
            "Every {}",
            crate::human_duration(std::time::Duration::from_secs(s))
        ),
    };
    format!(
        "{every}: removes tags unused for {}, and frees unused data {} after its last use",
        days(gc.retention_days),
        days(gc.grace_days)
    )
}

/// Confirm deletion of a `repository`, a `group` of repositories or a `flat` store and return
/// to the optional `back` tab.
pub(super) fn delete_form(
    h: &mut Html,
    v: &RegistryView,
    auth: &Auth,
    (what, name): (&str, &str),
    label: &str,
    back: Option<&str>,
) {
    h.raw("<form class=\"act\" method=\"post\" action=\"")
        .raw(DETAIL_PREFIX)
        .text(&v.id)
        .raw("/action\">");
    pages::csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"delete\">")
        .raw("<input type=\"hidden\" name=\"what\" value=\"")
        .text(what)
        .raw("\"><input type=\"hidden\" name=\"name\" value=\"")
        .text(name)
        .raw("\">");
    if let Some(back) = back {
        h.raw("<input type=\"hidden\" name=\"back\" value=\"")
            .text(back)
            .raw("\">");
    }
    h.raw("<button class=\"danger small\">")
        .text(label)
        .raw("</button></form>");
}

/// `name` whole when `valid` takes it, so a long name shows as what would go; anything else
/// [`display_safe`](vk_hub_proto::display_safe).
fn whole(name: &str, valid: impl Fn(&str) -> bool) -> String {
    if valid(name) {
        name.to_string()
    } else {
        vk_hub_proto::display_safe(name)
    }
}

/// Why an operator cannot delete from registry `v` here, when the registry says so.
fn no_deletes(h: &mut Html, v: &RegistryView) {
    match &v.row.inventory {
        Some(i) if !i.deletes => {
            h.raw("<p class=\"sub\">Update the registry to delete from here.</p>");
        }
        Some(_) if !v.row.takes_deletes() => {
            h.raw("<p class=\"sub\">To delete from here, add <code>delete</code> to the ")
                .raw("registry's <code>[hub] allow</code>.</p>");
        }
        _ => {}
    }
}

fn usage(h: &mut Html, v: &RegistryView, namespaces: &[NamespaceRow], auth: &Auth) {
    let Some(u) = &v.row.usage else {
        return;
    };
    let operator = auth.session.role >= Role::Operator;
    // A usage an older hub stored may hold names cut short: nothing is deleted by them.
    let deletes = operator && v.row.takes_deletes() && v.row.usage_names_whole;
    section(h, "Usage");
    kv(h, "Stored", &pages::bytes(u.stored_bytes));
    kv(h, "Referenced by tags", &pages::bytes(u.referenced_bytes));
    kv(
        h,
        "Contents",
        &format!(
            "{} tags, {} manifests, {} blobs",
            u.tags, u.manifests, u.blobs
        ),
    );
    kv(h, "Counted", &crate::utc(u.at));
    end_section(h);
    let unreadable = u.flat_unreadable == Some(true);
    if !u.flat.is_empty() || unreadable || u.flat_more {
        h.raw("<section><h2>Flat stores</h2>");
        if unreadable {
            h.raw("<p class=\"sub\">Some flat stores could not be counted and are not listed.</p>");
        }
        if u.flat_more {
            h.raw("<p class=\"sub\">This registry has more flat stores than the ")
                .text(u.flat.len().to_string())
                .raw(" listed.</p>");
        }
        h.raw("<table class=\"grid\"><thead><tr>")
            .raw("<th>prefix</th><th>objects</th><th>size</th><th>cap</th>")
            .raw(if deletes { "<th></th>" } else { "" })
            .raw("</tr></thead><tbody>");
        for f in &u.flat {
            h.raw("<tr><td>")
                .node(&format!("files/{}", f.prefix))
                .raw("</td><td>")
                .text(f.objects.to_string())
                .raw("</td><td>")
                .text(pages::bytes(f.bytes))
                .raw("</td><td>")
                .text(pages::bytes(f.cap));
            if deletes {
                h.raw("</td><td>");
                if valid_flat_prefix(&f.prefix) {
                    delete_form(h, v, auth, ("flat", &f.prefix), "Delete", None);
                }
            }
            h.raw("</td></tr>");
        }
        h.raw("</tbody></table>");
        if operator {
            no_deletes(h, v);
        }
        h.raw("</section>");
    }
    let groups = repo_groups(&u.repos, namespaces);
    let hidden = u.repos.iter().any(RepoUsage::is_empty);
    if groups.is_empty() && !hidden {
        return;
    }
    h.raw("<section><h2>Repositories</h2>");
    if groups.is_empty() {
        h.raw("<p class=\"empty\">No repositories with reported tags or data.</p>");
    } else {
        h.raw("<div class=\"repo-groups\"><div class=\"head\"><span>Area</span>")
            .raw("<span>Contents</span><span class=\"num\">Tags</span>")
            .raw("<span class=\"num\">Referenced</span></div>");
        for g in &groups {
            repo_group(h, v, auth, g, deletes);
        }
        h.raw("</div>");
    }
    if hidden {
        h.raw("<p class=\"sub\">Empty repositories are hidden.</p>");
    }
    if u.repos_truncated {
        h.raw("<p class=\"sub\">The registry reports only its ")
            .text(vk_hub_proto::registry::MAX_REPOS.to_string())
            .raw(" largest repositories.</p>");
    }
    if operator {
        no_deletes(h, v);
    }
    h.raw("</section>");
}

/// A storage area, GitLab instance and project, or the first path component for an unmatched
/// repository.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GroupKey {
    /// The storage area; `None` for a repository no area's path matches.
    area: Option<String>,
    /// The area's `{gitlab}` and `{project_id}` values in that order, omitting absent placeholders.
    /// An unmatched repository uses its first path component.
    values: Vec<String>,
}

impl GroupKey {
    /// The key as a form carries it: `<area>:<value>/<value>…`, the area empty for none.
    /// Neither an area's name nor a repository name holds `:`, nor a value `/`.
    fn form_value(&self) -> String {
        format!(
            "{}:{}",
            self.area.as_deref().unwrap_or(""),
            self.values.join("/")
        )
    }

    fn parse(value: &str) -> Option<Self> {
        let (area, values) = value.split_once(':')?;
        Some(GroupKey {
            area: (!area.is_empty()).then(|| area.to_string()),
            values: match values {
                "" => Vec::new(),
                v => v.split('/').map(String::from).collect(),
            },
        })
    }
}

/// One expandable group in the registry Overview.
struct RepoGroup<'a> {
    key: GroupKey,
    /// Area label with the project ID when present, or the first path component for an unmatched
    /// repository.
    label: String,
    /// Shared path through the fixed components, GitLab instance and project before the first
    /// other placeholder (e.g. `ci-build/gl/14`). File repositories use this path below `files/`.
    prefix: String,
    /// The pipelines its repositories belong to, for an area whose path has a pipeline ID.
    pipelines: Option<std::collections::BTreeSet<&'a str>>,
    /// Reported repositories in descending size order, excluding confirmed-empty ones.
    members: Vec<&'a RepoUsage>,
    tags: u64,
    bytes: u64,
}

impl RepoGroup<'_> {
    /// `37 pipelines` for storage kept by pipeline, else `3 repositories`.
    fn contents(&self) -> String {
        let (n, one, many) = match &self.pipelines {
            Some(pipelines) => (pipelines.len(), "pipeline", "pipelines"),
            None => (self.members.len(), "repository", "repositories"),
        };
        format!("{n} {}", if n == 1 { one } else { many })
    }

    /// Complete, valid names in descending repository size, up to one command's name and byte limits.
    fn deletable(&self) -> Vec<&str> {
        use vk_hub_proto::registry::{MAX_DELETE_BYTES, MAX_DELETE_NAMES};
        let mut bytes = 0;
        (self.members.iter())
            .map(|r| r.name.as_str())
            .filter(|n| valid_repository(n))
            .take(MAX_DELETE_NAMES)
            .take_while(|n| {
                bytes += n.len();
                bytes <= MAX_DELETE_BYTES
            })
            .collect()
    }
}

/// Match file repositories below `files/`. Prefer the most fixed components, then the most
/// components overall. Unmatched repositories use the first component of their original name.
fn group_of<'a>(
    name: &'a str,
    namespaces: &[NamespaceRow],
) -> (GroupKey, String, String, Option<&'a str>) {
    let below = name.strip_prefix("files/").unwrap_or(name);
    let area = (namespaces.iter())
        .filter_map(|ns| {
            let values = crate::store::filled_by(&ns.path, below)?;
            Some((ns, values))
        })
        .max_by_key(|(ns, _)| {
            let fixed = ns.path.split('/').filter(|c| !c.starts_with('{')).count();
            (fixed, ns.path.split('/').count())
        });
    let Some((ns, values)) = area else {
        let first = name.split('/').next().unwrap_or(name);
        let key = GroupKey {
            area: None,
            values: vec![first.to_string()],
        };
        return (key, first.to_string(), first.to_string(), None);
    };
    let value = |p: &str| values.iter().find(|(q, _)| *q == p).map(|(_, v)| *v);
    let mut label = super::access::label(&ns.name);
    if let Some(project) = value("{project_id}") {
        label.push_str(&format!(" · project {project}"));
    }
    // The shared prefix ends at the first placeholder outside the group key.
    let shared = (ns.path.split('/'))
        .take_while(|c| !c.starts_with('{') || matches!(*c, "{gitlab}" | "{project_id}"))
        .count();
    let prefix = below.split('/').take(shared).collect::<Vec<_>>().join("/");
    let key = GroupKey {
        area: Some(ns.name.clone()),
        values: ["{gitlab}", "{project_id}"]
            .into_iter()
            .filter_map(|p| value(p).map(String::from))
            .collect(),
    };
    (key, label, prefix, value("{pipeline_id}"))
}

/// Group all but confirmed-empty repositories by [`group_of`], largest group first.
fn repo_groups<'a>(repos: &'a [RepoUsage], namespaces: &[NamespaceRow]) -> Vec<RepoGroup<'a>> {
    let mut groups: Vec<RepoGroup> = Vec::new();
    for r in repos.iter().filter(|r| !r.is_empty()) {
        let (key, label, prefix, pipeline) = group_of(&r.name, namespaces);
        let at = match groups.iter().position(|g| g.key == key) {
            Some(at) => at,
            None => {
                groups.push(RepoGroup {
                    key,
                    label,
                    prefix,
                    pipelines: None,
                    members: Vec::new(),
                    tags: 0,
                    bytes: 0,
                });
                groups.len() - 1
            }
        };
        let g = &mut groups[at];
        if let Some(pipeline) = pipeline {
            g.pipelines.get_or_insert_default().insert(pipeline);
        }
        g.members.push(r);
        g.tags = g.tags.saturating_add(r.tags);
        g.bytes = g.bytes.saturating_add(r.bytes);
    }
    groups.sort_by(|a, b| {
        (b.bytes.cmp(&a.bytes))
            .then_with(|| a.prefix.cmp(&b.prefix))
            .then_with(|| a.key.area.cmp(&b.key.area))
            .then_with(|| a.key.values.cmp(&b.key.values))
    });
    groups
}

/// Repository `name` as its group shows it: its path below the group's `prefix`, a file
/// repository's marked as such, and `.` for the prefix itself.
fn member_path(name: &str, prefix: &str) -> String {
    let files = name.starts_with("files/");
    // An unmatched file repository's prefix is `files` itself.
    let below = match name.strip_prefix("files/") {
        Some(below) if below.starts_with(prefix) && !prefix.is_empty() => below,
        _ => name,
    };
    let rest = match below.strip_prefix(prefix) {
        Some("") => ".",
        Some(rest) if prefix.is_empty() => rest,
        Some(rest) => rest.strip_prefix('/').unwrap_or(below),
        None => below,
    };
    if files {
        format!("{rest} · files")
    } else {
        rest.to_string()
    }
}

/// Show group totals in the summary and repositories in the expanded view. When the registry
/// allows deletes, operators can delete eligible repositories individually or as a group.
fn repo_group(h: &mut Html, v: &RegistryView, auth: &Auth, g: &RepoGroup, deletes: bool) {
    h.raw("<details class=\"repos\"><summary><span class=\"name\"><strong>")
        .node(&g.label)
        .raw("</strong> <code>")
        .text(whole(&g.prefix, valid_repository))
        .raw("</code></span><span>")
        .text(g.contents())
        .raw("</span><span class=\"num\">")
        .text(format!(
            "{} tag{}",
            g.tags,
            if g.tags == 1 { "" } else { "s" }
        ))
        .raw("</span><span class=\"num\">")
        .text(pages::bytes(g.bytes))
        .raw("</span></summary><div class=\"members\">");
    let deletable = g.deletable();
    if deletes && !deletable.is_empty() {
        let label = match deletable.len() {
            1 => "Delete 1 repository".to_string(),
            n => format!("Delete {n} repositories"),
        };
        delete_form(h, v, auth, ("group", &g.key.form_value()), &label, None);
    }
    h.raw("<table class=\"grid repos\"><thead><tr><th>repository</th>")
        .raw("<th class=\"num\">tags</th><th class=\"num\">referenced</th>")
        .raw(if deletes { "<th></th>" } else { "" })
        .raw("</tr></thead><tbody>");
    for r in &g.members {
        let name = whole(&r.name, valid_repository);
        let shown = member_path(&name, &g.prefix);
        h.raw("<tr><td><code>")
            .text(shown)
            .raw("</code></td><td class=\"num\">")
            .text(r.tags.to_string())
            .raw("</td><td class=\"num\">")
            .text(pages::bytes(r.bytes));
        if deletes {
            h.raw("</td><td>");
            // A name cut or cleaned for display fails this, and names no other repository.
            if valid_repository(&r.name) {
                delete_form(h, v, auth, ("repository", &r.name), "Delete", None);
            }
        }
        h.raw("</td></tr>");
    }
    h.raw("</tbody></table></div></details>");
}

fn commands_table(h: &mut Html, v: &RegistryView, commands: &[RegistryCommandRow], now: u64) {
    h.raw("<section><h2>Commands</h2>");
    if commands.is_empty() {
        h.raw("<p class=\"empty\">none</p>");
    } else {
        h.raw("<table class=\"grid\"><thead><tr><th>issued</th><th>command</th>")
            .raw("<th>outcome</th></tr></thead><tbody>");
        for c in commands.iter().rev() {
            h.raw("<tr><td>");
            pages::at(h, c.issued_at)
                .raw("</td><td>")
                .text(crate::store::registry_operation_name(&c.command.op))
                .raw("</td><td>");
            match &c.outcome {
                None if c.command.expires_at <= now => h.raw("expired, never taken"),
                None => h.raw("not taken yet"),
                Some(Outcome::Accepted) if c.outcome_unknown(now) => {
                    h.raw("outcome unknown: the registry never reported how it ended")
                }
                Some(Outcome::Accepted) => h.raw("under way"),
                Some(Outcome::Done) => match &c.deleted {
                    Some(d) if d.kind == DeleteKind::Flat => h.text(format!(
                        "done: {} object{} deleted, {} freed",
                        d.removed,
                        if d.removed == 1 { "" } else { "s" },
                        pages::bytes(d.bytes_freed)
                    )),
                    Some(d) => h.text(format!(
                        "done: {} tag{} deleted; a later gc frees the blobs no other repository \
                         uses",
                        d.removed,
                        if d.removed == 1 { "" } else { "s" },
                    )),
                    None => h.raw("done"),
                },
                Some(Outcome::Failed { message }) => h.raw("failed: ").node(message),
                Some(Outcome::Refused { reason }) => h.raw("refused: ").node(reason),
                Some(Outcome::Expired) => h.raw("expired"),
            };
            h.raw("</td></tr>");
        }
        h.raw("</tbody></table>");
    }
    h.raw("<p><a href=\"/audit?node=")
        .text(&v.id)
        .raw("\">The registry's audit log</a></p></section>");
}

/// What an operator's form asks.
enum Act {
    ReadOnly(Option<bool>),
    Schedule(Option<GcPolicy>),
    GcNow {
        retention_days: u64,
        grace_days: u64,
        dry_run: bool,
    },
    Flat(FlatEdit),
    /// A new cap for the flat store bound at a storage area's prefix.
    Resize(u64),
}

fn act(form: &[(String, String)]) -> Result<Act, &'static str> {
    let number = |name: &str| {
        field(form, name)
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|n| *n > 0)
    };
    Ok(match field(form, "op").unwrap_or("") {
        "read-only" => Act::ReadOnly(Some(true)),
        "writable" => Act::ReadOnly(Some(false)),
        "read-only-default" => Act::ReadOnly(None),
        "flat-set" => {
            let prefix = field(form, "prefix").unwrap_or("").trim().to_string();
            let cap = field(form, "cap")
                .and_then(vk_hub_proto::registry::parse_size)
                .filter(|n| *n > 0);
            let evict_to_percent = match field(form, "evict_to_percent").map(str::trim) {
                None | Some("") => None,
                Some(v) => match v.parse::<u8>() {
                    Ok(p) if p <= 100 => Some(p),
                    _ => return Err("Refused. Evict to a percentage from 0 to 100."),
                },
            };
            let Some(cap) = cap else {
                return Err("Refused. The cap must be a size such as 50G.");
            };
            Act::Flat(FlatEdit::Set(FlatSetting {
                prefix,
                cap,
                evict_to_percent,
                durable: field(form, "durable").is_some().then_some(true),
            }))
        }
        "flat-resize" => match field(form, "cap")
            .and_then(vk_hub_proto::registry::parse_size)
            .filter(|n| *n > 0)
        {
            Some(cap) => Act::Resize(cap),
            None => return Err("Refused. The cap must be a size such as 50G."),
        },
        "flat-remove" => Act::Flat(FlatEdit::Remove {
            prefix: field(form, "prefix").unwrap_or("").to_string(),
        }),
        "gc-off" => Act::Schedule(None),
        "gc-schedule" => {
            // A form from before minutes were offered sends `every_hours`.
            let (every, unit) = match field(form, "every_hours") {
                Some(_) => (number("every_hours"), Some(3600)),
                None => (
                    number("every"),
                    match field(form, "every_unit") {
                        Some("hours") => Some(3600),
                        Some("minutes") => Some(60),
                        Some("seconds") => Some(1),
                        _ => None,
                    },
                ),
            };
            let Some(unit) = unit else {
                return Err("Refused. Choose hours, minutes or seconds for the gc interval.");
            };
            let (Some(every), Some(retention_days), Some(grace_days)) =
                (every, number("retention_days"), number("grace_days"))
            else {
                return Err(
                    "Refused. The interval, retention and grace must be whole numbers of \
                     at least 1.",
                );
            };
            let every_secs = match every.checked_mul(unit) {
                Some(secs) if secs >= GC_EVERY_MIN => secs,
                Some(_) => return Err("Refused. Run gc at most every 10 minutes."),
                None => return Err("Refused. The interval is too long."),
            };
            Act::Schedule(Some(GcPolicy {
                every_secs,
                retention_days,
                grace_days,
            }))
        }
        "gc-now" => {
            let (Some(retention_days), Some(grace_days)) =
                (number("retention_days"), number("grace_days"))
            else {
                return Err(
                    "Refused. The retention and grace must be whole numbers of at least 1.",
                );
            };
            Act::GcNow {
                retention_days,
                grace_days,
                dry_run: field(form, "dry_run").is_some(),
            }
        }
        _ => return Err("No such action."),
    })
}

/// `POST /registry/<id>/action`: an operator's steering of a registry, as the session's
/// principal; back to the registry's page. An update is asked again first, and may be posted
/// by htmx from `/updates` ([`update`]).
pub(super) async fn action(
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
    if field(&form, "op") == Some("update") {
        return updates::update(ui, site, htmx, &auth, &form, &KIND, id).await;
    }
    if field(&form, "op") == Some("delete") {
        return delete(ui, site, htmx, &auth, &form, id).await;
    }
    let act = match act(&form) {
        Ok(act) => act,
        Err(why) => return Ok(message(StatusCode::BAD_REQUEST, why)),
    };
    let area = field(&form, "area").map(|name| {
        let revision = field(&form, "revision").unwrap_or("");
        (name.to_string(), revision.to_string())
    });
    let back = match field(&form, "back") {
        Some("access") => format!("{DETAIL_PREFIX}{id}?tab=access"),
        _ => format!("{DETAIL_PREFIX}{id}"),
    };
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let registry = id.to_string();
    let done = blocking(move || {
        Ok(match act {
            Act::ReadOnly(r) => ops::read_only(&hub, &principal, &registry, r).map(|_| ()),
            Act::Schedule(s) => ops::gc_schedule(&hub, &principal, &registry, s).map(|_| ()),
            Act::Flat(edit) => area_flat(&hub, &registry, area.as_ref(), edit)
                .and_then(|edit| ops::flat(&hub, &principal, &registry, edit))
                .map(|_| ()),
            Act::Resize(cap) => resize(&hub, &principal, &registry, area.as_ref(), cap),
            Act::GcNow {
                retention_days,
                grace_days,
                dry_run,
            } => ops::gc(
                &hub,
                &principal,
                &registry,
                retention_days,
                grace_days,
                dry_run,
            )
            .map(|_| ()),
        })
    })
    .await?;
    match done {
        Ok(()) => Ok(see_other(&back)),
        Err(e) if e.is::<NotEnrolled>() => {
            Ok(message(StatusCode::NOT_FOUND, "There is no such registry."))
        }
        Err(e) => Ok(message(StatusCode::CONFLICT, &format!("Refused: {e:#}."))),
    }
}

/// Confirm the operator's delete before issuing the command.
async fn delete(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    id: &str,
) -> Result<Response<Body>> {
    let name = field(form, "name").unwrap_or("").to_string();
    let (what, question, shown) = match field(form, "what") {
        Some("group") => return delete_group(ui, site, htmx, auth, form, id, name).await,
        Some("repository") => (
            ops::Deletion::Repository { name: name.clone() },
            "Delete this repository? The registry deletes its tags when it runs the command. \
             A later gc frees the blobs no other repository uses, once their grace period has \
             passed. Repositories below it stay.",
            whole(&name, valid_repository),
        ),
        Some("flat") => (
            ops::Deletion::Flat {
                prefix: name.clone(),
            },
            "Delete every object in this flat store? The store stays available for new objects.",
            format!("files/{}", whole(&name, valid_flat_prefix)),
        ),
        _ => return Ok(message(StatusCode::BAD_REQUEST, "No such action.")),
    };
    let back = match field(form, "back") {
        Some("access") => format!("{DETAIL_PREFIX}{id}?tab=access"),
        _ => format!("{DETAIL_PREFIX}{id}"),
    };
    let mut detail = Html::new();
    detail
        .raw("<p class=\"names\"><strong>")
        .text(shown)
        .raw("</strong></p>");
    let ask = actions::Ask {
        path: format!("{DETAIL_PREFIX}{id}/action"),
        back: back.clone(),
        op: "delete".to_string(),
        what: question.into(),
        detail,
        asked: vec![
            ("what", field(form, "what").unwrap_or("").to_string()),
            ("name", name),
            ("back", field(form, "back").unwrap_or("").to_string()),
        ],
    };
    if let Some(asked) = actions::ask_first(
        &site.questions,
        super::fleet::layout,
        htmx,
        auth,
        form,
        &ask,
    )? {
        return Ok(asked);
    }
    let (hub, principal, registry) = (ui.hub.clone(), auth.session.principal(), id.to_string());
    let issued = blocking(move || Ok(ops::delete(&hub, &principal, &registry, what))).await?;
    match issued {
        Ok(_) => Ok(see_other(&back)),
        Err(e) if e.is::<NotEnrolled>() => {
            Ok(message(StatusCode::NOT_FOUND, "There is no such registry."))
        }
        Err(e) => Ok(actions::refused(
            htmx,
            StatusCode::CONFLICT,
            &format!("Refused: {e:#}."),
        )),
    }
}

/// Bind confirmation to repository names regardless of their report order.
fn names_digest(names: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    vk_hub_proto::to_hex(&Sha256::digest(sorted.join("\n").as_bytes()))
}

/// List the group's deletable repositories from the latest report. Refuse confirmation if
/// the list's membership changes. Issue one command for the confirmed names.
async fn delete_group(
    ui: &Ui,
    site: &FleetSite,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    id: &str,
    key: String,
) -> Result<Response<Body>> {
    let Some(wanted) = GroupKey::parse(&key) else {
        return Ok(message(StatusCode::BAD_REQUEST, "No such action."));
    };
    let (hub, registry, looked_up) = (ui.hub.clone(), id.to_string(), wanted);
    let found = blocking(move || {
        let Some(row) = hub.db.registry(&registry)? else {
            return Ok(None);
        };
        // The count the registry page shows: the latest as ranked now, not the row's.
        let (row, _) = hub.db.registry_as_of(&registry, row, crate::now_secs())?;
        let namespaces = hub.db.namespaces(&registry)?;
        let Some(usage) = row.usage else {
            return Ok(Some(None));
        };
        let group = repo_groups(&usage.repos, &namespaces)
            .into_iter()
            .find(|g| g.key == looked_up)
            .map(|g| {
                // A usage an older hub stored may hold names it cut short.
                let names: Vec<String> = match row.usage_names_whole {
                    true => g.deletable().into_iter().map(String::from).collect(),
                    false => Vec::new(),
                };
                let kept = usage.repos_truncated || names.len() < g.members.len();
                (g.label, g.prefix, names, kept)
            });
        Ok::<_, anyhow::Error>(Some(group))
    })
    .await?;
    let Some(group) = found else {
        return Ok(message(StatusCode::NOT_FOUND, "There is no such registry."));
    };
    let refused = |why: &str| Ok(actions::refused(htmx, StatusCode::CONFLICT, why));
    let (label, prefix, members, kept) = match group {
        None => {
            return refused("Refused: the registry reports no repository with tags or data there.");
        }
        Some((_, _, names, _)) if names.is_empty() => {
            return refused(
                "Refused: this group has no complete, valid repository names to delete.",
            );
        }
        Some(group) => group,
    };
    let back = format!("{DETAIL_PREFIX}{id}");
    let count = members.len();
    let mut detail = Html::new();
    detail
        .raw("<p class=\"names\"><strong>")
        .node(&label)
        .raw("</strong> <code>")
        .text(whole(&prefix, valid_repository))
        .raw("</code></p><ul class=\"names\">");
    for name in &members {
        detail.raw("<li><code>").text(name).raw("</code></li>");
    }
    detail.raw("</ul>");
    if kept {
        detail.raw("<p>Repositories outside that list are kept.</p>");
    }
    let what = match count {
        1 => "Delete this repository? The registry deletes its tags when it runs the command. \
              A later gc frees the blobs no other repository uses, once their grace period \
              has passed."
            .into(),
        n => format!(
            "Delete these {n} repositories? The registry deletes their tags when it runs the \
             command. A later gc frees the blobs no other repository uses, once their grace \
             period has passed."
        )
        .into(),
    };
    let ask = actions::Ask {
        path: format!("{DETAIL_PREFIX}{id}/action"),
        back: back.clone(),
        op: "delete".to_string(),
        what,
        detail,
        asked: vec![
            ("what", "group".to_string()),
            ("name", key),
            ("members", names_digest(&members)),
            ("back", field(form, "back").unwrap_or("").to_string()),
        ],
    };
    if let Some(asked) = actions::ask_first(
        &site.questions,
        super::fleet::layout,
        htmx,
        auth,
        form,
        &ask,
    )? {
        return Ok(asked);
    }
    let (hub, principal, registry) = (ui.hub.clone(), auth.session.principal(), id.to_string());
    let what = ops::Deletion::Repositories { names: members };
    let issued = blocking(move || Ok(ops::delete(&hub, &principal, &registry, what))).await?;
    match issued {
        Ok(_) => Ok(see_other(&back)),
        Err(e) if e.is::<NotEnrolled>() => Ok(message(
            StatusCode::NOT_FOUND,
            "There is no such registry: it left the hub, and nothing was deleted.",
        )),
        Err(e) => Ok(actions::refused(
            htmx,
            StatusCode::CONFLICT,
            &format!("Refused, nothing was deleted: {e:#}."),
        )),
    }
}

/// Row edits use the area's [`NamespaceRow::static_prefix`] after checking its revision.
/// Overview edits supply their own prefix.
fn area_flat(
    hub: &crate::server::Hub,
    registry: &str,
    area: Option<&(String, String)>,
    edit: FlatEdit,
) -> Result<FlatEdit> {
    let Some(area) = area else {
        return Ok(edit);
    };
    let prefix = area_prefix(hub, registry, area)?;
    Ok(match edit {
        FlatEdit::Set(s) => FlatEdit::Set(FlatSetting { prefix, ..s }),
        FlatEdit::Remove { .. } => FlatEdit::Remove { prefix },
    })
}

/// Change only the cap of the hub binding at the area's exact prefix, as `actor`.
/// Check the area revision as in [`area_flat`] and refuse a resize if the binding is absent at
/// lookup.
fn resize(
    hub: &crate::server::Hub,
    actor: &str,
    registry: &str,
    area: Option<&(String, String)>,
    cap: u64,
) -> Result<()> {
    let area = area.ok_or_else(|| anyhow::anyhow!("resizing requires a storage area"))?;
    let prefix = area_prefix(hub, registry, area)?;
    let row = hub
        .db
        .registry(registry)?
        .ok_or_else(|| NotEnrolled(registry.to_string()))?;
    let Some(s) = row
        .desired
        .and_then(|d| d.flat)
        .and_then(|l| l.into_iter().find(|s| s.prefix == prefix))
    else {
        anyhow::bail!("files/{prefix} has no current hub binding. Reload the area");
    };
    ops::flat(
        hub,
        actor,
        registry,
        FlatEdit::Set(FlatSetting { cap, ..s }),
    )
    .map(drop)
}

/// Look up the named area's fixed prefix and reject a stale page revision.
fn area_prefix(
    hub: &crate::server::Hub,
    registry: &str,
    (name, revision): &(String, String),
) -> Result<String> {
    let ns = hub
        .db
        .namespaces(registry)?
        .into_iter()
        .find(|n| n.name == *name)
        .ok_or_else(|| anyhow::anyhow!("there is no storage area {name}"))?;
    if ns.revision() != *revision {
        anyhow::bail!("storage area {name} changed meanwhile. Reload the area");
    }
    ns.static_prefix()
        .ok_or_else(|| anyhow::anyhow!("storage area {name}'s path has no fixed prefix"))
}
