//! Storage links to *Directory subjects* at `/registries/subjects`. The page lists
//! `hub.toml` subjects first, then stored subjects by name. Open `?subject=…` for the TOML.
//! Viewers and operators can use *Test a job* (`?tab=test`) to see per-subject and
//! combined grants, as in `vk-hub subjects explain`.
//!
//! Operators add, edit and remove stored subjects by posting to the same path. Each
//! write form carries the generation at open time. The store audits changes under
//! the session's principal.

use anyhow::Result;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use vk_hub_proto::job::{RefType, valid_pipeline_source};
use vk_hub_proto::token::{DirGrant, Handoff};

use super::fleet::FleetSite;
use super::html::Html;
use super::jobs::percent_encode;
use super::{
    Auth, Body, Ui, actions, blocking, field, fleet, html_response, message, pages, registries,
};
use crate::dir_subjects::{self as ops, Explained, Probe, Subjects};
use crate::dirs::{DirSubject, ProjectSel, dir_text};
use crate::store::{GitlabRow, Role, SubjectRow, SubjectsChanged};

pub(super) const PATH: &str = "/registries/subjects";
const TEST: &str = "/registries/subjects?tab=test";

/// Room for a 16 KiB stored subject as TOML, with comments and form encoding.
const MAX_SUBJECT_FORM: usize = 128 * 1024;

/// On Storage and each registry's Job access tab.
pub(super) fn link(h: &mut Html) {
    h.raw("<p><a href=\"")
        .raw(PATH)
        .raw("\">Directory subjects</a> decide which jobs may publish to which directories ")
        .raw("on the hub's artifact registry.</p>");
}

fn heading(h: &mut Html, here: &str) {
    h.raw("<h1>Directory subjects</h1><nav class=\"tabs\" aria-label=\"Directory subjects\">");
    for (path, label) in [(PATH, "Subjects"), (TEST, "Test a job")] {
        h.raw("<a href=\"").raw(path).raw("\"");
        if here == path {
            h.raw(" aria-current=\"page\"");
        }
        h.raw(">").raw(label).raw("</a>");
    }
    h.raw("</nav>");
}

fn layout(status: StatusCode, auth: &Auth, main: &Html) -> Response<Body> {
    html_response(
        status,
        fleet::layout("Directory subjects", PATH, auth, main),
    )
}

fn subject_href(label: &str) -> String {
    format!("{PATH}?subject={}", percent_encode(label))
}

pub(super) async fn get(query: Option<&str>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let q = super::decode_form(query.unwrap_or("").as_bytes());
    if field(&q, "tab") == Some("test") {
        return test_job(&q, auth, ui).await;
    }
    let hub = ui.hub.clone();
    let (subjects, gitlabs) =
        blocking(move || Ok((ops::list(&hub.db)?, hub.db.gitlabs()?))).await?;
    let operator = auth.session.role >= Role::Operator;
    let mut h = Html::new();
    heading(&mut h, PATH);
    if let Some(name) = field(&q, "subject") {
        let Some((_, subject)) = subjects
            .labeled()
            .into_iter()
            .find(|(label, _)| label == name)
        else {
            return Ok(message(StatusCode::NOT_FOUND, "There is no such subject."));
        };
        let row = subjects.stored.iter().find(|r| r.name == name);
        let toml = ops::to_toml(subject)?;
        h.raw("<h2>").text(name).raw("</h2>");
        metadata(&mut h, row);
        if !subject.route.is_empty() {
            routes(&mut h, subject);
        }
        if operator && row.is_some() {
            let d = Draft {
                name,
                toml: &toml,
                new: false,
                generation: subjects.generation,
            };
            editor(&mut h, &d, &gitlabs, auth);
            remove_form(&mut h, &d, auth);
        } else {
            h.raw("<pre>").text(toml).raw("</pre>");
        }
    } else if operator && field(&q, "new") == Some("1") {
        let d = Draft {
            name: "",
            toml: "",
            new: true,
            generation: subjects.generation,
        };
        h.raw("<h2>Add a subject</h2>");
        editor(&mut h, &d, &gitlabs, auth);
    } else {
        list(&mut h, &subjects, &gitlabs, operator);
    }
    Ok(layout(StatusCode::OK, auth, &h))
}

fn list(h: &mut Html, subjects: &Subjects, gitlabs: &[(String, GitlabRow)], operator: bool) {
    h.raw("<p>Generation ")
        .text(subjects.generation)
        .raw(" · The hub tries <code>hub.toml</code> subjects first, then stored subjects by ")
        .raw("name.</p>")
        .raw("<p class=\"sub\">Changes apply from the next placement pass. Issued tokens keep ")
        .raw("their directories until they expire. Select a subject to see its TOML.</p>");
    if operator {
        h.raw("<p class=\"actions\"><a href=\"")
            .raw(PATH)
            .raw("?new=1\">Add a subject</a></p>");
    }
    if subjects.config.is_empty() && subjects.stored.is_empty() {
        h.raw("<p class=\"empty\">No directory subjects.</p>");
        return;
    }
    h.raw("<div class=\"scroll\"><table class=\"grid\"><thead><tr>");
    pages::header_cells(
        h,
        &["SUBJECT", "GITLAB", "JOBS AND GRANTS", "VERSION AND UPDATE"],
    );
    h.raw("</tr></thead><tbody>");
    let mut row = |label: &str, subject: &DirSubject, stored: Option<&SubjectRow>| {
        h.raw("<tr><td><a href=\"")
            .text(subject_href(label))
            .raw("\">")
            .text(label)
            .raw("</a></td><td>");
        match gitlabs.iter().find(|(_, g)| g.id == subject.gitlab) {
            Some((name, _)) => h.text(name),
            None => h.text(&subject.gitlab).raw(" (not enrolled)"),
        };
        h.raw("</td><td>");
        if subject.route.is_empty() {
            h.text(subject.summary());
        } else {
            h.text(routed_jobs(subject)).raw(" · ");
            match subject.route.len() {
                1 => h.raw("1 route"),
                n => h.text(n).raw(" routes"),
            };
        }
        h.raw("</td><td>");
        metadata(h, stored);
        h.raw("</td></tr>");
    };
    for (i, subject) in subjects.config.iter().enumerate() {
        row(&ops::config_label(i), subject, None);
    }
    for r in &subjects.stored {
        row(&r.name, &r.subject, Some(r));
    }
    h.raw("</tbody></table></div>");
}

fn conditions(
    ref_type: Option<RefType>,
    protected: Option<bool>,
    refs: &[String],
    jobs: &[String],
    source: &[String],
) -> Vec<String> {
    let mut when = Vec::new();
    if let Some(kind) = ref_type {
        when.push(match kind {
            RefType::Branch => "branches".to_string(),
            RefType::Tag => "tags".to_string(),
        });
    }
    if let Some(p) = protected {
        when.push(if p { "protected" } else { "unprotected" }.to_string());
    }
    if !refs.is_empty() {
        when.push(format!("refs {}", refs.join(" ")));
    }
    if !jobs.is_empty() {
        when.push(format!("jobs {}", jobs.join(" | ")));
    }
    if !source.is_empty() {
        when.push(format!("source {}", source.join(" ")));
    }
    when
}

fn routed_jobs(s: &DirSubject) -> String {
    let mut jobs = vec![match &s.project {
        ProjectSel::Id(id) => format!("project {id}"),
        ProjectSel::Path(glob) => format!("projects {glob}"),
    }];
    jobs.extend(conditions(
        s.ref_type,
        s.protected,
        &s.refs,
        &s.jobs,
        &s.source,
    ));
    if !s.products.is_empty() {
        jobs.push(format!("products {}", s.products.join(" ")));
    }
    jobs.join(", ")
}

fn routes(h: &mut Html, subject: &DirSubject) {
    h.raw("<h3>Routes</h3><p>")
        .text(routed_jobs(subject))
        .raw(
            "</p><p class=\"sub\">The first matching route decides, even if it grants nothing.</p>",
        )
        .raw("<div class=\"scroll\"><table class=\"grid\"><thead><tr>");
    pages::header_cells(h, &["ROUTE", "CONDITIONS", "GRANTS AND HANDOFF"]);
    h.raw("</tr></thead><tbody>");
    for (i, r) in subject.route.iter().enumerate() {
        let when = conditions(r.ref_type, r.protected, &r.refs, &r.jobs, &r.source);
        h.raw("<tr><td>").text(i + 1).raw("</td><td>");
        if when.is_empty() {
            h.raw("otherwise");
        } else {
            h.text(when.join(", "));
        }
        h.raw("</td><td>");
        if !r.grant.is_empty() {
            let dirs: Vec<_> = r
                .grant
                .iter()
                .map(|rule| DirGrant {
                    dir: rule.dir.clone(),
                    owned: None,
                    via: rule.via,
                    trust: rule.trust.clone(),
                })
                .collect();
            grants(h, &dirs, None);
        }
        if let Some(rule) = &r.handoff {
            h.raw("Handoff from <code>")
                .text(&rule.from)
                .raw("</code> by ")
                .text(&rule.issuer)
                .raw(" to ")
                .text(rule.publishers.join(" | "));
        } else if r.grant.is_empty() {
            h.raw("nothing");
        }
        h.raw("</td></tr>");
    }
    h.raw("</tbody></table></div>");
}

fn metadata(h: &mut Html, row: Option<&SubjectRow>) {
    h.raw("<div class=\"sub\">");
    if let Some(r) = row {
        h.raw("Version ").text(r.version).raw(" · ");
        pages::time(h, r.updated_at, &crate::utc(r.updated_at));
        h.raw(" by ").text(&r.updated_by);
    } else {
        h.raw("Managed in hub.toml");
    }
    h.raw("</div>");
}

/// Keep the submitted TOML and generation when redisplaying a rejected edit.
struct Draft<'a> {
    name: &'a str,
    toml: &'a str,
    new: bool,
    generation: u64,
}

fn form_start(h: &mut Html, d: &Draft, op: &'static str, auth: &Auth) {
    h.raw("<form class=\"")
        .raw(if op == "remove" { "act" } else { "wide" })
        .raw("\" method=\"post\" action=\"")
        .raw(PATH)
        .raw("\">");
    pages::csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"")
        .raw(op)
        .raw("\"><input type=\"hidden\" name=\"generation\" value=\"")
        .text(d.generation)
        .raw("\">");
    if d.new {
        h.raw("<label>Name <input required maxlength=\"64\" autocomplete=\"off\" ")
            .raw("name=\"name\" value=\"")
            .text(d.name)
            .raw("\"></label>");
    } else {
        h.raw("<input type=\"hidden\" name=\"name\" value=\"")
            .text(d.name)
            .raw("\">");
    }
}

const EXAMPLE: &str = r#"[[subject]]
gitlab = "0123456789abcdef0123456789abcdef"
project = 42

[[subject.route]]
source = ["schedule"]
grant = [{ dir = "reports:nightly/" }]

[[subject.route]]
grant = []"#;

fn editor(h: &mut Html, d: &Draft, gitlabs: &[(String, GitlabRow)], auth: &Auth) {
    h.raw("<p class=\"sub\">Generation ")
        .text(d.generation)
        .raw(" · One <code>[[subject]]</code> table or its keys alone. ")
        .raw("Use the GitLab enrollment ID for <code>gitlab</code>.</p>");
    if !gitlabs.is_empty() {
        h.raw("<details class=\"fold\"><summary>GitLab enrollment IDs</summary><ul>");
        for (name, row) in gitlabs {
            h.raw("<li>")
                .text(name)
                .raw(" · <code>")
                .text(&row.id)
                .raw("</code></li>");
        }
        h.raw("</ul></details>");
    }
    form_start(h, d, if d.new { "add" } else { "change" }, auth);
    h.raw("<label>Subject TOML <textarea name=\"toml\" rows=\"14\" spellcheck=\"false\" ")
        .raw("required placeholder=\"")
        .text(EXAMPLE)
        .raw("\">\n")
        .text(d.toml)
        .raw("</textarea></label><button class=\"primary\">")
        .raw(if d.new { "Add" } else { "Save" })
        .raw("</button></form>");
}

fn remove_form(h: &mut Html, d: &Draft, auth: &Auth) {
    form_start(h, d, "remove", auth);
    h.raw("<button class=\"danger\">Remove this subject</button></form>");
}

const STALE: &str = "The subjects changed since this form was opened. Review the current \
                     subjects and open a new form.";

/// Add or change a stored subject, or confirm its removal.
pub(super) async fn action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &FleetSite,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) =
        match super::check_post_sized(req, ui, Role::Operator, MAX_SUBJECT_FORM).await? {
            Ok(checked) => checked,
            Err((status, text)) => return Ok(actions::refused(htmx, status, text)),
        };
    let Some(generation) = field(&form, "generation").and_then(|g| g.parse::<u64>().ok()) else {
        return Ok(message(
            StatusCode::BAD_REQUEST,
            "Missing or invalid subjects generation.",
        ));
    };
    let name = field(&form, "name").unwrap_or("");
    let op = field(&form, "op");
    if op == Some("remove") {
        if !crate::store::valid_subject_name(name) {
            return Ok(message(StatusCode::BAD_REQUEST, "No such subject name."));
        }
        let hub = ui.hub.clone();
        let (current, rows) = blocking(move || hub.db.stored_dir_subjects()).await?;
        if current != generation {
            return Ok(message(StatusCode::CONFLICT, STALE));
        }
        if !rows.iter().any(|r| r.name == name) {
            return Ok(message(
                StatusCode::NOT_FOUND,
                "There is no such stored subject.",
            ));
        }
        let mut detail = Html::new();
        detail
            .raw("<p>Directory subject <strong>")
            .text(name)
            .raw("</strong></p>");
        let ask = actions::Ask {
            path: PATH.into(),
            back: PATH.into(),
            op: "remove".into(),
            what: "Remove this subject? Issued tokens keep their directories until they expire."
                .into(),
            detail,
            asked: vec![
                ("name", name.to_string()),
                ("generation", generation.to_string()),
            ],
        };
        if let Some(asked) =
            actions::ask_first(&site.questions, fleet::layout, htmx, &auth, &form, &ask)?
        {
            return Ok(asked);
        }
        let hub = ui.hub.clone();
        let actor = auth.session.principal();
        let name = name.to_string();
        return match blocking(move || ops::remove(&hub, &actor, &name, Some(generation))).await {
            Ok(true) => Ok(registries::see_other(PATH)),
            Ok(false) => Ok(message(
                StatusCode::NOT_FOUND,
                "There is no such stored subject.",
            )),
            Err(e) if e.is::<SubjectsChanged>() => Ok(message(StatusCode::CONFLICT, STALE)),
            Err(e) => Err(e),
        };
    }
    let new = match op {
        Some("add") => true,
        Some("change") => false,
        _ => return Ok(message(StatusCode::BAD_REQUEST, "No such action.")),
    };
    let d = Draft {
        name,
        toml: field(&form, "toml").unwrap_or(""),
        new,
        generation,
    };
    save(&d, &auth, ui).await
}

/// Adding cannot overwrite a subject. Editing cannot recreate a deleted subject.
async fn save(d: &Draft<'_>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let hub = ui.hub.clone();
    let ((current, rows), gitlabs) =
        blocking(move || Ok((hub.db.stored_dir_subjects()?, hub.db.gitlabs()?))).await?;
    let refused = |status, why: &str| {
        let mut h = Html::new();
        heading(&mut h, PATH);
        h.raw("<p class=\"callout warn\" role=\"alert\">")
            .text(why)
            .raw("</p>");
        if d.new {
            h.raw("<h2>Add a subject</h2>");
        } else {
            h.raw("<h2>Change ").text(d.name).raw("</h2>");
        }
        editor(&mut h, d, &gitlabs, auth);
        h.raw("<p><a href=\"")
            .raw(PATH)
            .raw("\">Back to subjects</a></p>");
        layout(status, auth, &h)
    };
    // `put` checks the generation again in case another write follows this read.
    if current != d.generation {
        return Ok(refused(StatusCode::CONFLICT, STALE));
    }
    let exists = rows.iter().any(|r| r.name == d.name);
    if d.new && exists {
        return Ok(refused(
            StatusCode::CONFLICT,
            &format!("A subject named {} already exists.", d.name),
        ));
    }
    if !d.new && !exists {
        return Ok(refused(
            StatusCode::NOT_FOUND,
            "There is no such stored subject.",
        ));
    }
    let subject = match ops::parse(d.toml) {
        Ok(subject) => subject,
        Err(e) => return Ok(refused(StatusCode::BAD_REQUEST, &format!("Refused: {e}"))),
    };
    let hub = ui.hub.clone();
    let actor = auth.session.principal();
    let (name, generation) = (d.name.to_string(), d.generation);
    let saved =
        blocking(move || Ok(ops::put(&hub, &actor, &name, &subject, Some(generation)))).await?;
    Ok(match saved {
        Ok(_) => registries::see_other(PATH),
        Err(e) if e.is::<SubjectsChanged>() => refused(StatusCode::CONFLICT, STALE),
        Err(e) => refused(StatusCode::CONFLICT, &format!("Refused: {e:#}")),
    })
}

const SOURCES: &[&str] = &[
    "push",
    "schedule",
    "web",
    "api",
    "trigger",
    "pipeline",
    "parent_pipeline",
    "merge_request_event",
];

/// Parse the relay's job fields, using zero for an unknown project ID.
fn probe(q: &[(String, String)]) -> Result<Probe, String> {
    let get = |key| field(q, key).unwrap_or("");
    let project_id = match get("project_id").trim() {
        "" if get("project").trim().is_empty() => {
            return Err("Enter a project path or ID.".to_string());
        }
        "" => 0,
        id => id
            .parse::<u64>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or("Enter a positive project ID.")?,
    };
    if get("ref").is_empty() || get("job").is_empty() {
        return Err("Enter the job's ref and name.".to_string());
    }
    let ref_type = match get("ref_type") {
        "" => None,
        "branch" => Some(RefType::Branch),
        "tag" => Some(RefType::Tag),
        _ => return Err("Choose branch, tag or unknown.".to_string()),
    };
    let probe = Probe {
        gitlab: get("gitlab").to_string(),
        project_id,
        project_path: get("project").trim().to_string(),
        ref_type,
        git_ref: get("ref").to_string(),
        protected: get("protected") == "1",
        job_name: get("job").to_string(),
        source: Some(get("source").trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    };
    probe.check().map_err(|why| format!("Refused: {why}."))?;
    Ok(probe)
}

/// Viewers can also test a job by GET. The result includes the generation used.
async fn test_job(q: &[(String, String)], auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let mut h = Html::new();
    heading(&mut h, TEST);
    if auth.gitlabs.is_empty() {
        h.raw("<p class=\"empty\">No GitLab instance has enrolled yet.</p>");
        return Ok(layout(StatusCode::OK, auth, &h));
    }
    h.raw("<p class=\"sub\">Supply both project path and ID to test subjects that select by ")
        .raw("either. Leave the ref type or pipeline source unknown if the relay does not ")
        .raw("report it. Subjects that filter by source skip jobs with an unknown source.</p>")
        .raw("<form class=\"wide\" method=\"get\" action=\"")
        .raw(PATH)
        .raw("\"><input type=\"hidden\" name=\"tab\" value=\"test\">")
        .raw("<label>GitLab <select name=\"gitlab\" required>");
    let option = |h: &mut Html, selected: Option<&str>, value: &str, label: &str| {
        h.raw("<option value=\"").text(value).raw("\"");
        if selected == Some(value) {
            h.raw(" selected");
        }
        h.raw(">").text(label).raw("</option>");
    };
    for name in &auth.gitlabs {
        option(&mut h, field(q, "gitlab"), name, name);
    }
    h.raw("</select></label>");
    let input = |h: &mut Html, label: &str, name: &str, hint: &str| {
        h.raw("<label>")
            .text(label)
            .raw(" <input type=\"text\" name=\"")
            .text(name)
            .raw("\" autocomplete=\"off\" placeholder=\"")
            .text(hint)
            .raw("\" value=\"")
            .text(field(q, name).unwrap_or(""))
            .raw("\"></label>");
    };
    input(&mut h, "Project path", "project", "wab/api");
    input(&mut h, "Project ID", "project_id", "1172");
    input(&mut h, "Ref", "ref", "main");
    h.raw("<label>Ref type <select name=\"ref_type\">");
    for (value, label) in [("", "Unknown"), ("branch", "Branch"), ("tag", "Tag")] {
        option(&mut h, field(q, "ref_type"), value, label);
    }
    h.raw("</select></label><label><input type=\"checkbox\" name=\"protected\" value=\"1\"");
    if field(q, "protected") == Some("1") {
        h.raw(" checked");
    }
    h.raw("> Protected</label>");
    input(&mut h, "Job name", "job", "build iso");
    h.raw("<label>Pipeline source <select name=\"source\">");
    let source = field(q, "source").map(str::trim);
    option(&mut h, source, "", "Unknown");
    for value in SOURCES {
        option(&mut h, source, value, value);
    }
    if let Some(value) = source
        && !SOURCES.contains(&value)
        && valid_pipeline_source(value)
    {
        option(&mut h, source, value, value);
    }
    h.raw("</select></label><button class=\"primary\">Test</button></form>");
    if let Some(gitlab) = field(q, "gitlab") {
        let result = if auth.gitlabs.iter().any(|g| g == gitlab) {
            probe(q)
        } else {
            Err("Choose an enrolled GitLab instance.".to_string())
        };
        match result {
            Err(why) => {
                h.raw("<p class=\"callout warn\" role=\"alert\">")
                    .text(why)
                    .raw("</p>");
            }
            Ok(job) => {
                let hub = ui.hub.clone();
                let out = blocking(move || ops::explain(&hub.db, &job)).await?;
                explanation(&mut h, &out);
            }
        }
    }
    Ok(layout(StatusCode::OK, auth, &h))
}

fn explanation(h: &mut Html, out: &Explained) {
    h.raw("<section><h2>Matching subjects</h2><p class=\"sub\">Generation ")
        .text(out.generation)
        .raw("</p>");
    if let Some(why) = &out.error {
        h.raw("<p class=\"callout warn\" role=\"alert\"><strong>Placement would fail.</strong> ")
            .text(why)
            .raw("</p>");
    }
    if out.matched.is_empty() {
        h.raw("<p class=\"empty\">No subject matches this job.</p>");
    }
    for m in &out.matched {
        h.raw("<h3><a href=\"")
            .text(subject_href(&m.label))
            .raw("\">")
            .text(&m.label)
            .raw("</a>");
        if let Some(n) = m.route {
            h.raw(" · route ").text(n);
        }
        h.raw("</h3>");
        grants(h, &m.grants, m.handoff.as_ref());
        if let Some(note) = &m.note {
            h.raw("<p class=\"sub\">").text(note).raw("</p>");
        }
    }
    if out.truncated {
        h.raw("<p class=\"sub\">Some matching subjects or grants are not shown.</p>");
    }
    h.raw("</section>");
    if !out.overlaps.is_empty() {
        h.raw("<section><h2>Overlaps</h2><p class=\"sub\">Directories several subjects ")
            .raw("grant. The registry chooses among a job's grants by the entry each owns, its ")
            .raw("trust and delegation.</p><ul>");
        for (dir, sources) in &out.overlaps {
            h.raw("<li><code>")
                .text(dir)
                .raw("</code> · ")
                .text(sources.join(", "))
                .raw("</li>");
        }
        h.raw("</ul></section>");
    }
    h.raw(if out.error.is_some() {
        "<section><h2>Combined grants</h2>"
    } else {
        "<section><h2>Resolved grants</h2>"
    });
    grants(h, &out.dirs, out.handoff.as_ref());
    h.raw("<p class=\"sub\">Placement also checks the job's identity, and the token's ")
        .raw("size with the node's other grants.</p></section>");
}

fn grants(h: &mut Html, dirs: &[DirGrant], handoff: Option<&Handoff>) {
    if dirs.is_empty() {
        h.raw("<p class=\"sub\">No directory grants.</p>");
    } else {
        h.raw("<ul class=\"access\">");
        for d in dirs {
            h.raw("<li><code>").text(dir_text(d)).raw("</code>");
            if let Some(entry) = d.owned_entry() {
                h.raw(" · owns <code>").text(entry).raw("</code>");
            }
            h.raw("</li>");
        }
        h.raw("</ul>");
    }
    if let Some(rule) = handoff {
        h.raw("<p>Handoff</p><ul>");
        for target in &rule.issue {
            h.raw("<li>Issues tickets for <code>")
                .text(target)
                .raw("</code></li>");
        }
        for from in &rule.redeem {
            h.raw("<li>Redeems tickets from <code>")
                .text(&from.from)
                .raw("</code> issued by ")
                .text(&from.issuer)
                .raw("</li>");
        }
        h.raw("</ul>");
    }
}
