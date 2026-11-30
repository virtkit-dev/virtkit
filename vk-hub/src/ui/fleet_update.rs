//! The [fleet update](`crate::fleet_update`) on `/updates` targets the newest held
//! `MAJOR.MINOR.PATCH` version. It updates the hub, GitLab relays, registries and nodes in
//! that order. Viewers follow progress. Operators can start, pause, resume and abort under
//! the same fleet rules as `vk-hub fleet-update`. Starting and aborting require confirmation.

use anyhow::Result;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};

use super::fleet::{FleetSite, UPDATES_PATH, layout, said_so};
use super::html::Html;
use super::{Body, Ui, actions, blocking, field};
use crate::fleet_update::{Action, FleetUpdate, MemberStatus, Phase, PlanState, Preview};
use crate::store::Role;

pub(super) const PATH: &str = "/updates/everything";

/// The current preview and the newest update holding the fleet, or the latest update if none holds.
pub(super) struct View {
    pub(super) preview: Preview,
    pub(super) latest: Option<FleetUpdate>,
}

impl View {
    pub(super) fn read(hub: &crate::server::Hub) -> Result<View> {
        Ok(View {
            preview: crate::fleet_update::preview(hub)?,
            latest: crate::fleet_update::current(hub)?,
        })
    }
}

/// Show progress while running or paused, or while work finishes after an abort.
/// Otherwise show the preview. The page supplies the htmx CSRF header so operators
/// can share the fragment rendered with `steer`.
pub(super) fn part(h: &mut Html, view: &View, steer: bool, now: u64) {
    h.raw("<section><h2>Update everything</h2>");
    if let Some(f) = view.latest.as_ref().filter(|f| f.row.holds()) {
        progress(h, f, steer, now);
        h.raw("</section>");
        return;
    }
    if let Some(f) = &view.latest {
        h.raw("<p class=\"sub\">Last: ")
            .text(&f.row.version)
            .raw(", ");
        match &f.row.state {
            PlanState::Done => h.raw("done"),
            PlanState::Aborted { reason } => h.raw("aborted: ").node(reason),
            PlanState::Running | PlanState::Paused { .. } => h.text(f.row.state.name()),
        };
        h.raw(", started by ")
            .text(&f.row.created_by)
            .raw(" ")
            .html(&super::pages::at_html(f.row.created_at))
            .raw(".</p>");
    }
    offer(h, &view.preview, steer);
    h.raw("</section>");
}

/// Offer operators the previewed update when any member is behind or has no reported version.
fn offer(h: &mut Html, p: &Preview, steer: bool) {
    let Some(version) = &p.version else {
        h.raw("<p class=\"empty\">The hub holds no MAJOR.MINOR.PATCH release.</p>");
        return;
    };
    let (behind, unknown) = (p.behind(), p.unknown());
    if behind + unknown == 0 {
        h.raw("<p class=\"empty\">Everything runs ")
            .text(version)
            .raw(" or newer.</p>");
        return;
    }
    h.raw("<p>")
        .text(behind)
        .raw(" of ")
        .text(p.members().count())
        .raw(" report a version older than or incomparable with ")
        .text(version);
    match unknown {
        0 => {}
        1 => {
            h.raw(", and 1 has not reported its version");
        }
        n => {
            h.raw(", and ")
                .text(n)
                .raw(" have not reported their version");
        }
    }
    h.raw(
        ": the hub first, then GitLab relays, registries and nodes, each once the previous \
         phase runs it or newer and is back.</p>",
    );
    counts(h, p);
    if !p.blockers.is_empty() {
        h.raw("<p><span class=\"badge bad\">blocked</span></p><ul>");
        for why in &p.blockers {
            h.raw("<li>").node(why).raw("</li>");
        }
        h.raw("</ul>");
    }
    if steer {
        h.raw("<form method=\"post\" action=\"")
            .raw(PATH)
            .raw("\" hx-post=\"")
            .raw(PATH)
            .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"start\">")
            .raw("<input type=\"hidden\" name=\"version\" value=\"")
            .text(version)
            .raw("\"><input type=\"hidden\" name=\"plan\" value=\"")
            .text(&p.fingerprint)
            .raw("\"><button class=\"primary\"");
        if !p.blockers.is_empty() {
            h.raw(" disabled");
        }
        h.raw(">Update everything to ")
            .text(version)
            .raw("</button></form>");
    }
}

/// Member, behind, unknown version and offline counts by phase.
fn counts(h: &mut Html, p: &Preview) {
    h.raw("<table class=\"grid\"><thead><tr><th>phase</th><th>members</th><th>behind</th>")
        .raw("<th>version unknown</th><th>offline</th></tr></thead><tbody>");
    for phase in Phase::MEMBERS {
        let members: Vec<_> = p.members().filter(|(ph, _)| *ph == phase).collect();
        if members.is_empty() {
            continue;
        }
        let count = |f: &dyn Fn(&crate::fleet_update::Candidate) -> bool| {
            members.iter().filter(|(_, c)| f(c)).count()
        };
        h.raw("<tr><td>")
            .raw(phase_title(phase))
            .raw("</td><td>")
            .text(members.len())
            .raw("</td><td>")
            .text(count(&|c| c.behind))
            .raw("</td><td>")
            .text(count(&|c| c.unknown()))
            .raw("</td><td>")
            .text(count(&|c| !c.connected))
            .raw("</td></tr>");
    }
    h.raw("</tbody></table>");
}

fn phase_title(phase: Phase) -> &'static str {
    match phase {
        Phase::Hub => "Hub",
        Phase::Relays => "GitLab relays",
        Phase::Registries => "Registries",
        Phase::Nodes => "Nodes",
        Phase::Done => "Done",
    }
}

/// Progress by nonempty phase and the controls available in the current state.
fn progress(h: &mut Html, f: &FleetUpdate, steer: bool, now: u64) {
    let r = &f.row;
    h.raw("<p>To ")
        .text(&r.version)
        .raw(", started by ")
        .text(&r.created_by)
        .raw(" ");
    h.html(&super::pages::at_html(r.created_at)).raw(": ");
    match &r.state {
        PlanState::Running => h.raw("<span class=\"badge busy\">running</span>"),
        PlanState::Paused { reason } => h
            .raw("<span class=\"badge warn\">paused</span> ")
            .node(reason),
        PlanState::Aborted { reason } => h
            .raw("<span class=\"badge bad\">aborted</span> ")
            .node(reason)
            .raw("; the updates under way end first"),
        PlanState::Done => h.raw("<span class=\"badge ok\">done</span>"),
    };
    h.raw("</p><table class=\"grid\"><thead><tr><th>phase</th><th>updated</th>")
        .raw("<th>now</th></tr></thead><tbody>");
    for phase in Phase::MEMBERS {
        let members = r.phase_members(phase);
        if members.is_empty() {
            continue;
        }
        let verified = members
            .iter()
            .filter(|m| matches!(m.status, MemberStatus::Verified { .. }))
            .count();
        h.raw("<tr><td>")
            .raw(phase_title(phase))
            .raw("</td><td>")
            .text(verified)
            .raw(" / ")
            .text(members.len())
            .raw("</td><td>");
        current(h, r, phase, now);
        h.raw("</td></tr>");
    }
    h.raw("</tbody></table>");
    if steer && r.format <= crate::fleet_update::FORMAT {
        h.raw("<div class=\"actions\">");
        match r.state {
            PlanState::Running => button(h, &f.id, "pause", "Pause"),
            PlanState::Paused { .. } => button(h, &f.id, "resume", "Resume"),
            _ => {}
        }
        if matches!(r.state, PlanState::Running | PlanState::Paused { .. }) {
            button(h, &f.id, "abort", "Abort");
        }
        h.raw("</div>");
    }
}

fn current(h: &mut Html, r: &crate::fleet_update::PlanRow, phase: Phase, now: u64) {
    let members = r.phase_members(phase);
    if members
        .iter()
        .all(|m| matches!(m.status, MemberStatus::Verified { .. }))
    {
        h.raw("<span class=\"badge ok\">done</span>");
        return;
    }
    if phase > r.phase {
        h.raw("waiting for the ").raw(r.phase.name());
        return;
    }
    if let Some(m) = members
        .iter()
        .find(|m| matches!(m.status, MemberStatus::Failed { .. }))
        && let MemberStatus::Failed { reason, .. } = &m.status
    {
        h.raw("<span class=\"badge bad\">failed</span> ")
            .node(reason);
        return;
    }
    if phase == Phase::Nodes {
        match &r.rollout {
            Some(id) => h
                .raw("rollout <a href=\"")
                .raw(super::fleet::ROLLOUTS_PATH)
                .raw("\"><code>")
                .text(crate::rollout::short_id(id))
                .raw("</code></a>"),
            None => h.raw("waiting for every node to be back"),
        };
        return;
    }
    match members
        .iter()
        .find(|m| !matches!(m.status, MemberStatus::Verified { .. }))
    {
        Some(m) => {
            h.node(&m.hostname);
            match &m.status {
                MemberStatus::Updating { since, .. } => h
                    .raw(": <span class=\"badge busy\">updating</span> for ")
                    .text(crate::human_duration(std::time::Duration::from_secs(
                        now.saturating_sub(*since),
                    ))),
                _ => h.raw(": waiting for it to be in session and back"),
            };
        }
        None => {
            h.raw("waiting for every one to be back");
        }
    }
}

fn button(h: &mut Html, id: &str, op: &'static str, label: &'static str) {
    h.raw("<form method=\"post\" action=\"")
        .raw(PATH)
        .raw("\" hx-post=\"")
        .raw(PATH)
        .raw("\" hx-swap=\"none\"><input type=\"hidden\" name=\"op\" value=\"")
        .raw(op)
        .raw("\"><input type=\"hidden\" name=\"id\" value=\"")
        .text(id)
        .raw("\"><button>")
        .raw(label)
        .raw("</button></form>");
}

/// Show release digests, counts by phase and offline hostnames before confirmation.
fn detail(p: &Preview) -> Html {
    let mut h = Html::new();
    let r = &p.releases;
    h.raw("<ul>");
    for (program, sha) in [
        ("vk-hub", &r.hub),
        ("vk-gitlab", &r.gitlab),
        ("vk-registry", &r.registry),
        ("vk", &r.vk),
    ] {
        if let Some(sha) = sha {
            h.raw("<li>")
                .raw(program)
                .raw(" <code title=\"")
                .text(sha)
                .raw("\">")
                .text(crate::store::short(sha))
                .raw("</code></li>");
        }
    }
    h.raw("</ul>");
    counts(&mut h, p);
    let offline: Vec<String> = p
        .members()
        .filter(|(_, c)| !c.connected)
        .map(|(_, c)| c.hostname.clone())
        .collect();
    if !offline.is_empty() {
        h.raw("<p>Offline, waited for in their turn: ")
            .node(&offline.join(", "))
            .raw(".</p>");
    }
    h
}

/// Start rejects a stale version or plan fingerprint before confirmation. Pause, Resume and
/// Abort use the displayed update ID. Abort also requires confirmation. Success returns
/// an htmx status line or redirects to `/updates`.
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
    let op = field(&form, "op").unwrap_or("").to_string();
    let version = field(&form, "version").unwrap_or("").to_string();
    let shown = field(&form, "plan").unwrap_or("").to_string();
    let id = field(&form, "id").unwrap_or("").to_string();
    if matches!(op.as_str(), "pause" | "resume" | "abort") && id.is_empty() {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "Refused: no fleet update named. Reload the page.",
        ));
    }
    let ask = match op.as_str() {
        "start" => {
            let hub = ui.hub.clone();
            let p = blocking(move || crate::fleet_update::preview(&hub)).await?;
            if p.version.as_deref() != Some(version.as_str()) || p.fingerprint != shown {
                return Ok(actions::refused(
                    htmx,
                    StatusCode::CONFLICT,
                    "Refused: what the update would do changed since it was shown. Look at it \
                     again.",
                ));
            }
            Some(actions::Ask {
                path: PATH.to_string(),
                back: UPDATES_PATH.to_string(),
                op: op.clone(),
                what: format!(
                    "Update everything to {version}? The hub updates itself first, then GitLab \
                     relays, registries and nodes are updated in turn, each phase once the \
                     previous one runs {version} or newer and is back."
                )
                .into(),
                detail: detail(&p),
                asked: vec![("version", version.clone()), ("plan", shown.clone())],
            })
        }
        "abort" => Some(actions::Ask {
            path: PATH.to_string(),
            back: UPDATES_PATH.to_string(),
            op: op.clone(),
            what: "Abort updating everything? Nothing more is updated; updates under way end, \
                   and what was updated stays."
                .into(),
            detail: Html::new(),
            asked: vec![("id", id.clone())],
        }),
        _ => None,
    };
    if let Some(ask) = ask
        && let Some(asked) = actions::ask_first(&site.questions, layout, htmx, &auth, &form, &ask)?
    {
        return Ok(asked);
    }
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let done = blocking(move || {
        let steer = |action| {
            crate::fleet_update::steer(&hub, &principal, Some(&id), action).map(|f| {
                Some(format!(
                    "The update to {} is {}.",
                    f.row.version,
                    f.row.state.name()
                ))
            })
        };
        Ok(match op.as_str() {
            "start" => crate::fleet_update::start(&hub, &principal, &version, Some(&shown))
                .map(|f| Some(format!("Updating everything to {}.", f.row.version))),
            "pause" => steer(Action::Pause),
            "resume" => steer(Action::Resume),
            "abort" => steer(Action::Abort),
            _ => Ok(None),
        })
    })
    .await?;
    let said = match done {
        Ok(Some(said)) => said,
        Ok(None) => {
            return Ok(actions::refused(
                htmx,
                StatusCode::BAD_REQUEST,
                "No such action.",
            ));
        }
        Err(e) => {
            let said = vk_hub_proto::display_safe(&format!("{e:#}"));
            return Ok(actions::refused(
                htmx,
                StatusCode::CONFLICT,
                &format!("Refused: {said}."),
            ));
        }
    };
    if !htmx {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut().insert(
            hyper::header::LOCATION,
            hyper::header::HeaderValue::from_static(UPDATES_PATH),
        );
        return Ok(resp);
    }
    Ok(said_so(&said))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet_update::{Candidate, Member, PlanRow, Releases};

    fn candidate(id: &str, version: &str, behind: bool, connected: bool) -> Candidate {
        Candidate {
            id: id.into(),
            hostname: format!("host-{id}"),
            version: Some(version.into()),
            connected,
            behind,
            unhealthy: Vec::new(),
        }
    }

    fn preview(blockers: Vec<String>) -> Preview {
        Preview {
            version: Some("0.200.0".into()),
            releases: Releases {
                vk: Some("ab".repeat(32)),
                ..Releases::default()
            },
            hub: candidate("hub", "0.200.0", false, true),
            relays: Vec::new(),
            registries: vec![candidate("g", "0.199.0", true, false)],
            nodes: vec![candidate("n", "0.199.0", true, true)],
            blockers,
            fingerprint: "f1f1".into(),
        }
    }

    /// The offer shows behind and offline counts and binds Start to the preview. Blockers
    /// explain why Start is disabled. Viewers see no button.
    #[test]
    fn the_offer_shows_what_it_would_do_and_why_it_cannot() {
        let view = View {
            preview: preview(Vec::new()),
            latest: None,
        };
        let mut h = Html::new();
        part(&mut h, &view, true, 0);
        let text = h.into_string();
        for want in [
            "2 of 3 report a version older than or incomparable with 0.200.0",
            "<td>Registries</td><td>1</td><td>1</td><td>0</td><td>1</td>",
            "name=\"plan\" value=\"f1f1\"",
            "<button class=\"primary\">Update everything to 0.200.0</button>",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        let blocked = View {
            preview: preview(vec!["the hub holds no vk-registry <0.200.0>".into()]),
            latest: None,
        };
        let mut h = Html::new();
        part(&mut h, &blocked, true, 0);
        let text = h.into_string();
        assert!(
            text.contains("<button class=\"primary\" disabled>"),
            "{text}"
        );
        assert!(text.contains("no vk-registry &lt;0.200.0&gt;"), "{text}");
        let mut h = Html::new();
        part(&mut h, &view, false, 0);
        assert!(!h.into_string().contains("<button"));
    }

    #[test]
    fn the_offer_counts_unknown_versions_apart() {
        let mut p = preview(Vec::new());
        p.nodes.push(Candidate {
            version: None,
            ..candidate("m", "", false, true)
        });
        let mut h = Html::new();
        part(
            &mut h,
            &View {
                preview: p,
                latest: None,
            },
            true,
            0,
        );
        let text = h.into_string();
        for want in [
            "2 of 4 report a version older than or incomparable with 0.200.0, and 1 has not reported its version",
            "<td>Nodes</td><td>2</td><td>1</td><td>1</td><td>0</td>",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
    }

    /// A paused update shows phase counts, the failure, waiting phases and operator controls.
    #[test]
    fn progress_shows_each_phase_and_the_buttons_its_state_allows() {
        let member = |id: &str, status| Member {
            id: id.into(),
            hostname: format!("host-{id}"),
            from: Some("0.199.0".into()),
            status,
            turn_at: None,
            unhealthy: Vec::new(),
            done_at: None,
            last_command: None,
        };
        let row = PlanRow {
            format: crate::fleet_update::FORMAT,
            version: "0.200.0".into(),
            created_at: 1,
            created_by: "uid 0".into(),
            releases: Releases::default(),
            state: PlanState::Paused {
                reason: "host-r2: offline".into(),
            },
            phase: Phase::Relays,
            phase_since: 1,
            hub: member("hub", MemberStatus::Verified { at: 2 }),
            relays: vec![
                member("r1", MemberStatus::Verified { at: 3 }),
                member(
                    "r2",
                    MemberStatus::Failed {
                        reason: "offline".into(),
                        at: 4,
                        command: None,
                    },
                ),
            ],
            registries: vec![member("g1", MemberStatus::Pending)],
            nodes: Vec::new(),
            rollout: None,
        };
        let view = View {
            preview: Preview::default(),
            latest: Some(FleetUpdate::new("ab".repeat(16), row)),
        };
        let mut h = Html::new();
        part(&mut h, &view, true, 10);
        let text = h.into_string();
        for want in [
            "<span class=\"badge warn\">paused</span> host-r2: offline",
            "<td>Hub</td><td>1 / 1</td><td><span class=\"badge ok\">done</span>",
            "<td>GitLab relays</td><td>1 / 2</td><td><span class=\"badge bad\">failed</span> offline",
            "<td>Registries</td><td>0 / 1</td><td>waiting for the GitLab relays",
            "<button>Resume</button>",
            "<button>Abort</button>",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(!text.contains("<button>Pause</button>"));
        // A newer plan format has no controls.
        let mut later = view.latest.clone().unwrap();
        later.row.format = crate::fleet_update::FORMAT + 1;
        let view = View {
            latest: Some(later),
            ..view
        };
        let mut h = Html::new();
        part(&mut h, &view, true, 10);
        assert!(!h.into_string().contains("<button"));
    }
}
