//! Operators stop or reboot pinned runs with `vk stop` or `vk reboot`. Dev environments
//! start in their recorded workspace (`vk dev up`). Stop (`vk dev stop --state-dir`) and
//! Remove (`vk delete`) use the confirmed state directory, so name reuse cannot redirect
//! either action. Stop affects only that VM and succeeds if it is already down. Remove
//! requires a stale environment whose listing confirms directory ownership. A missing identity
//! or a run recipe prevents removal. Use `vk clean --stale` for environments that never
//! booted. The runner controls CI jobs.
//!
//! Every action is a `POST` the UI's checks pass ([`super::check_post`]), done as the
//! session's principal and recorded in the audit log before it runs and as it ends. One that
//! cannot be taken back — a stop, a reboot, a removal — is asked again first, on a form of its
//! own: the policy allows no `confirm()`. The question is answered once, by the session it
//! was asked of, and only while what it was asked about is as it was — the same `vk run` for
//! a VM, the same boot for a dev environment. The command runs in the background, one at a
//! time on each thing acted on, and the pages show it under way and how it ended.
//!
//! A start runs `vk dev up` in the workspace and environment `vk dev list` records, which
//! reads the workspace's own config: `vk dev list` records no `--dev-config`, so an
//! environment booted from a config kept elsewhere is started again from a shell.

use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use vk_hub_proto::{Workload, WorkloadKind};

use super::dev::{DevRow, dev_name};
use super::html::Html;
use super::local::{self, LocalSite};
use super::pages::{self, csrf_field};
use super::{Auth, Body, Ui};
use crate::local::{Action, NotStarted};
use crate::store::Role;

/// How long a stop or a reboot may take: `vk stop` waits up to 210 seconds itself.
const STOP_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long `vk dev up` may take: it may build the environment's images first.
const UP_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// How long a question stays answerable.
const QUESTION_LIFE: Duration = Duration::from_secs(10 * 60);

/// The most questions kept, answered or not; the oldest goes first.
const MAX_QUESTIONS: usize = 1024;

/// The VM ID keeps the action attached across renames.
pub(super) fn key(w: &Workload) -> String {
    vm_key(&w.id)
}

fn vm_key(id: &str) -> String {
    format!("vm/{id}")
}

/// Use the key from [`resolve_dev_key`], or derive it from the row as listed.
pub(super) fn dev_key(row: &DevRow) -> String {
    row.key.clone().unwrap_or_else(|| key_on(row, row.dir()))
}

/// Derive the VM page's action key from the canonical state directory. The registry records
/// that path, but `vk dev list` can reach it through a symlink under `$HOME`. Fall back to
/// the listed absolute path, then to the environment name. Each listing resolves its rows
/// once on a blocking worker.
pub(super) fn resolve_dev_key(row: &DevRow) -> String {
    let canonical = row.dir().and_then(|d| std::fs::canonicalize(d).ok());
    key_on(
        row,
        canonical
            .as_deref()
            .and_then(std::path::Path::to_str)
            .or(row.dir()),
    )
}

fn key_on(row: &DevRow, dir: Option<&str>) -> String {
    match dir {
        Some(dir) => vm_key(&local::workload_id(dir)),
        None => format!("dev/{}", row.name),
    }
}

/// The actions a VM's page offers, as `(op, label)`: those [`vm_command`] has a command for.
pub(super) fn vm_ops(w: &Workload) -> Vec<(&'static str, &'static str)> {
    [("stop", "Stop"), ("reboot", "Reboot")]
        .into_iter()
        .filter(|(op, _)| vm_command(w, op).is_some())
        .collect()
}

/// Prefer the `vk run` pid. Fall back to its exact state directory when the list has no pid.
fn vm_command(w: &Workload, op: &str) -> Option<Vec<OsString>> {
    let target = || match w.pid {
        Some(pid) => Some(OsString::from(pid.to_string())),
        None => super::local::exact_state_dir(w).map(OsString::from),
    };
    match (w.kind, op) {
        (WorkloadKind::Run, "stop") => Some(vec!["stop".into(), "--".into(), target()?]),
        (WorkloadKind::Run, "reboot") => Some(vec!["reboot".into(), "--".into(), target()?]),
        // By its state dir, once the list shows it is a dev environment's.
        (WorkloadKind::Dev, "stop") => {
            dev_name(w)?;
            let mut dir = OsString::from("--state-dir=");
            dir.push(super::local::exact_state_dir(w)?);
            Some(vec!["dev".into(), "stop".into(), dir])
        }
        _ => None,
    }
}

/// What the VM is, in the audit log.
fn vm_about(w: &Workload) -> String {
    format!("VM {} ({})", w.id, w.state_dir)
}

/// `POST /vm/<id>/action`.
pub(super) async fn vm_action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &LocalSite,
    id: &str,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(refused(htmx, status, text)),
    };
    let Some((w, _)) = site.local.workload(id) else {
        return Ok(refused(
            htmx,
            StatusCode::NOT_FOUND,
            "No such VM is running on this machine.",
        ));
    };
    let op = super::field(&form, "op").unwrap_or("");
    let Some(args) = vm_command(&w, op) else {
        return Ok(refused(htmx, StatusCode::BAD_REQUEST, "No such action."));
    };
    let back = format!("/vm/{id}");
    let ask = Ask {
        path: format!("{back}/action"),
        back: back.clone(),
        op: op.to_string(),
        what: match (w.kind, op) {
            (_, "reboot") => "Reboot this VM? Its guest restarts on the same disks.".into(),
            (WorkloadKind::Dev, _) => {
                "Stop this environment? The guest powers off. The environment's state is kept \
                 for the next start."
                    .into()
            }
            _ => "Stop this VM? The guest powers off, and the VM is gone until you run it again."
                .into(),
        },
        detail: Html::new(),
        // The `vk run` it was asked about: its pid, and when it started, which tells two
        // apart where the list has no pid.
        asked: vec![("pid", or_dash(w.pid)), ("started", or_dash(w.started_at))],
    };
    if let Some(asked) = ask_first(&site.questions, local::layout, htmx, &auth, &form, &ask)? {
        return Ok(asked);
    }
    let act = Act {
        key: key(&w),
        about: vm_about(&w),
        args,
        timeout: STOP_TIMEOUT,
    };
    run(ui, site, htmx, &auth, act, &back, true).await
}

/// The actions `/dev` offers `row`, as `(op, label)`.
pub(super) fn dev_ops(row: &DevRow) -> Vec<(&'static str, &'static str)> {
    let mut ops = Vec::new();
    if row.running() {
        // Stop requires an absolute state directory.
        if row.dir().is_some() {
            ops.push(("stop", "Stop"));
        }
    } else if !row.active()
        && row.workspace.is_some()
        && row.environment.is_some()
        && !row.has("workspace-missing")
    {
        ops.push(("start", "Start"));
    }
    if row.removable() {
        ops.push(("gc", "Remove"));
    }
    ops
}

/// The `vk` arguments for `op` on `row`, and how long they may take.
fn dev_command(row: &DevRow, op: &str) -> Option<(Vec<OsString>, Duration)> {
    if !dev_ops(row).iter().any(|(o, _)| *o == op) {
        return None;
    }
    Some(match op {
        "stop" => (
            vec![
                "dev".into(),
                "stop".into(),
                format!("--state-dir={}", row.dir()?).into(),
            ],
            STOP_TIMEOUT,
        ),
        "start" => (
            vec![
                "dev".into(),
                "up".into(),
                // Joined, so a value starting with `-` is never taken for an option.
                format!("--workspace={}", row.workspace.as_deref()?).into(),
                format!("--environment={}", row.environment.as_deref()?).into(),
            ],
            UP_TIMEOUT,
        ),
        "gc" => (
            vec![
                "delete".into(),
                "--yes".into(),
                "--".into(),
                row.dir()?.into(),
            ],
            STOP_TIMEOUT,
        ),
        _ => return None,
    })
}

/// `POST /dev/<name>/action`.
pub(super) async fn dev_action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &LocalSite,
    name: &str,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(refused(htmx, status, text)),
    };
    let op = super::field(&form, "op").unwrap_or("").to_string();
    // Read again, so a start goes to its recorded workspace and a removal only to one that is
    // still stale. The state dir asked about is the one acted on.
    let rows = site
        .dev_list
        .get(&site.local, &ui.hub, Duration::ZERO)
        .await;
    let row = match &*rows {
        Ok(rows) => rows.iter().find(|r| r.name == name),
        Err(why) => {
            eprintln!("vk-hub: ui: {why}");
            return Ok(refused(
                htmx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "`vk dev list` failed. See the hub's log for the cause.",
            ));
        }
    };
    let Some(row) = row else {
        return Ok(refused(
            htmx,
            StatusCode::NOT_FOUND,
            "This host keeps no such dev environment.",
        ));
    };
    let Some((args, timeout)) = dev_command(row, &op) else {
        return Ok(refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "This environment does not offer that action in its current state.",
        ));
    };
    if op != "start" {
        let ask = Ask {
            path: format!("/dev/{name}/action"),
            back: "/dev".to_string(),
            what: match op.as_str() {
                "gc" => {
                    "Remove this environment's state, including its storage, keys and identity? \
                     The environment is not running. This cannot be undone."
                        .into()
                }
                _ => "Stop this environment? The guest powers off. The environment's state is \
                     kept for the next start."
                    .into(),
            },
            op,
            detail: Html::new(),
            // The boot it was asked about, and the state dir it is on.
            asked: vec![
                ("booted", or_dash(row.booted_secs)),
                ("dir", or_dash(row.dir())),
            ],
        };
        if let Some(asked) = ask_first(&site.questions, local::layout, htmx, &auth, &form, &ask)? {
            return Ok(asked);
        }
    }
    let act = Act {
        key: dev_key(row),
        about: format!("dev environment {name}"),
        args,
        timeout,
    };
    run(ui, site, htmx, &auth, act, "/dev", false).await
}

/// A figure as a question's hidden field carries it: `-` for none.
fn or_dash(n: Option<impl std::fmt::Display>) -> String {
    n.map_or_else(|| "-".to_string(), |n| n.to_string())
}

/// What an action runs, and on what.
struct Act {
    /// What it is one at a time on, and shown under.
    key: String,
    /// What it acts on, in the audit log.
    about: String,
    args: Vec<OsString>,
    timeout: Duration,
}

/// Start `act` as the session's action, and answer: for htmx, a line saying it started,
/// swapped into the flash; else back to `back`, which shows how it ends as it does if `live`,
/// and once reloaded otherwise.
async fn run(
    ui: &Ui,
    site: &LocalSite,
    htmx: bool,
    auth: &Auth,
    act: Act,
    back: &str,
    live: bool,
) -> Result<Response<Body>> {
    let principal = auth.session.principal();
    let started = site
        .local
        .start(
            &ui.hub,
            &act.key,
            act.about,
            act.args,
            act.timeout,
            &principal,
        )
        .await;
    let command = match started {
        Ok(command) => command,
        Err(NotStarted::Busy) => {
            return Ok(refused(
                htmx,
                StatusCode::CONFLICT,
                "Refused: another action on this VM or environment is already running. Wait for \
                 it to end.",
            ));
        }
        Err(NotStarted::Unaudited) => {
            return Ok(refused(
                htmx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Nothing was run: the hub could not write the audit log. See the hub's log for \
                 the cause.",
            ));
        }
    };
    eprintln!("vk-hub: ui: {principal} ran `{command}`");
    if !htmx {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_str(back)?);
        return Ok(resp);
    }
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\">Started <code>")
        .node(&command)
        .raw(if live {
            "</code>. Its result shows on this page and in the audit log.</div>"
        } else {
            "</code>. Reload the page to see its result. The audit log records it too.</div>"
        });
    Ok(swap_none(super::html_response(StatusCode::OK, h)))
}

/// The questions asked, by the nonce each one's form carries: unanswered, or answered and kept
/// until they would have expired, so that an answer posted again — a page resending a post
/// whose reply was lost — is told it was answered rather than asked too long ago. A hub
/// updating itself hands them to the release it executes ([`Questions::take`]).
#[derive(Default)]
pub struct Questions(Mutex<HashMap<String, Question>>);

struct Question {
    /// The CSRF token of the session it was asked of.
    session: String,
    path: String,
    op: String,
    /// What it was asked about, as its form's hidden fields have it; emptied once answered.
    asked: Vec<(String, String)>,
    at: Instant,
    answered: bool,
}

/// What a question is asked about, as `(field, value)`: what must be as it was for its answer
/// to count.
pub(super) type Asked = Vec<(&'static str, String)>;

/// A question as a hub hands it to the release it executes: its nonce, and the time it has
/// left rather than when it was asked, an [`Instant`] meaning nothing to another process. No
/// `Debug`: `session` is the CSRF token of the session it was asked of.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct HandedQuestion {
    pub nonce: String,
    pub session: String,
    pub path: String,
    pub op: String,
    pub asked: Vec<(String, String)>,
    pub answered: bool,
    pub left_ms: u64,
}

/// A question an action asks first.
pub(super) struct Ask {
    /// The action's path, which the answer posts to.
    pub(super) path: String,
    /// The page it is asked from.
    pub(super) back: String,
    pub(super) op: String,
    /// The question: markup when borrowed, plain text when built at the time.
    pub(super) what: std::borrow::Cow<'static, str>,
    /// What it would do, in detail, shown below the question.
    pub(super) detail: Html,
    pub(super) asked: Asked,
}

/// Why an answer does not count.
const UNKNOWN: &str = "Refused: this question was asked too long ago, or of another session. \
                       Start the action again.";
const CHANGED: &str = "Refused: it changed since you were asked. Look at it again.";
const ANSWERED: &str = "Refused: this question was answered already, and its action is not done \
                        twice. The page and the audit log show whether it ran.";

impl Questions {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Keep `q`, and return the nonce its form answers it by.
    fn ask(&self, q: Question) -> Result<String> {
        let nonce = crate::random_hex(16)?;
        self.keep(nonce.clone(), q);
        Ok(nonce)
    }

    /// Keep `q` under `nonce`, dropping those expired and, past [`MAX_QUESTIONS`], the oldest.
    fn keep(&self, nonce: String, q: Question) {
        let mut kept = self.lock();
        kept.retain(|_, q| q.at.elapsed() < QUESTION_LIFE);
        if kept.len() >= MAX_QUESTIONS
            && let Some(oldest) = kept
                .iter()
                .min_by_key(|(_, q)| q.at)
                .map(|(n, _)| n.clone())
        {
            kept.remove(&oldest);
        }
        kept.insert(nonce, q);
    }

    /// Answer the question `nonce` if it was asked of `session` for `op` on `path` about
    /// `asked`, the form `posted` it so, it has not expired and was not answered yet: marked
    /// answered, so it is answered once. One asked of another is left to it; one asked about
    /// something else is left unanswered. One answered already says so before anything else
    /// is compared, as what it acted on may have changed since.
    fn answer(
        &self,
        nonce: &str,
        session: &str,
        path: &str,
        op: &str,
        asked: &Asked,
        posted: bool,
    ) -> Result<(), &'static str> {
        let mut kept = self.lock();
        let q = kept.get_mut(nonce).ok_or(UNKNOWN)?;
        if q.at.elapsed() >= QUESTION_LIFE {
            kept.remove(nonce);
            return Err(UNKNOWN);
        }
        if q.session != session || q.path != path || q.op != op {
            return Err(UNKNOWN);
        }
        if q.answered {
            return Err(ANSWERED);
        }
        let same = (q.asked.iter().map(|(f, v)| (f.as_str(), v.as_str())))
            .eq(asked.iter().map(|(f, v)| (*f, v.as_str())));
        if !posted || !same {
            return Err(CHANGED);
        }
        q.answered = true;
        q.asked = Vec::new();
        Ok(())
    }

    /// Every question live, taken for the release the hub hands over to: none is answered
    /// here until they are given back ([`Questions::restore`]).
    pub fn take(&self) -> Vec<HandedQuestion> {
        let taken = std::mem::take(&mut *self.lock());
        let mut handed: Vec<_> = taken
            .into_iter()
            .filter_map(|(nonce, q)| {
                let left = QUESTION_LIFE.checked_sub(q.at.elapsed())?;
                Some(HandedQuestion {
                    nonce,
                    session: q.session,
                    path: q.path,
                    op: q.op,
                    asked: q.asked,
                    answered: q.answered,
                    left_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
                })
            })
            .collect();
        // Newest first: what a hand-over keeps when it cannot carry them all.
        handed.sort_by_key(|q| std::cmp::Reverse(q.left_ms));
        handed
    }

    /// Restore questions after a failed hand-over or accept them from the previous hub.
    /// Each keeps its remaining lifetime, capped at [`QUESTION_LIFE`].
    pub fn restore(&self, handed: Vec<HandedQuestion>) {
        for h in handed {
            let left = Duration::from_millis(h.left_ms).min(QUESTION_LIFE);
            // Asked before this host's clock began, at worst: given its whole life again.
            let at =
                (Instant::now().checked_sub(QUESTION_LIFE - left)).unwrap_or_else(Instant::now);
            let q = Question {
                session: h.session,
                path: h.path,
                op: h.op,
                asked: h.asked,
                at,
                answered: h.answered,
            };
            self.keep(h.nonce, q);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Question>> {
        // Entries replaced whole: nothing half-written for a panic to leave behind.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Confirm an irreversible action. Return `None` when `form` answers `ask`, otherwise the
/// question or a refusal. Plain forms show the question in a page built with `layout`.
pub(super) fn ask_first(
    questions: &Questions,
    layout: Layout,
    htmx: bool,
    auth: &Auth,
    form: &[(String, String)],
    ask: &Ask,
) -> Result<Option<Response<Body>>> {
    if super::field(form, "confirm") != Some("yes") {
        return confirm(questions, layout, htmx, auth, ask).map(Some);
    }
    Ok(answered(questions, auth, form, ask)
        .err()
        .map(|why| refused(htmx, StatusCode::CONFLICT, why)))
}

/// Wrap a page's main content in the site's layout, as [`super::local::layout`].
pub(super) type Layout = fn(&str, &str, &Auth, &Html) -> Html;

/// Whether `form` answers `ask`, asked of this session, with what it was asked about as it is
/// now.
fn answered(
    questions: &Questions,
    auth: &Auth,
    form: &[(String, String)],
    ask: &Ask,
) -> Result<(), &'static str> {
    let nonce = super::field(form, "nonce").ok_or(UNKNOWN)?;
    let posted = ask
        .asked
        .iter()
        .all(|(field, value)| super::field(form, field) == Some(value.as_str()));
    questions.answer(nonce, &auth.csrf, &ask.path, &ask.op, &ask.asked, posted)
}

/// Confirm an irreversible action with a form answered once. In the flash, it posts by
/// htmx; on a standalone page, it posts as a plain form. That page has no flash, and the
/// action returns a redirect or a page.
fn confirm(
    questions: &Questions,
    layout: Layout,
    htmx: bool,
    auth: &Auth,
    ask: &Ask,
) -> Result<Response<Body>> {
    let nonce = questions.ask(Question {
        session: auth.csrf.clone(),
        path: ask.path.clone(),
        op: ask.op.clone(),
        asked: (ask.asked.iter())
            .map(|(field, value)| ((*field).to_string(), value.clone()))
            .collect(),
        at: Instant::now(),
        answered: false,
    })?;
    let mut form = Html::new();
    form.raw("<form method=\"post\" action=\"")
        .text(&ask.path)
        .raw("\"");
    if htmx {
        form.raw(" hx-post=\"")
            .text(&ask.path)
            .raw("\" hx-swap=\"none\"");
    }
    form.raw(">");
    csrf_field(&mut form, auth);
    form.raw("<input type=\"hidden\" name=\"op\" value=\"")
        .text(&ask.op)
        .raw("\">");
    for (field, value) in &ask.asked {
        form.raw("<input type=\"hidden\" name=\"")
            .raw(field)
            .raw("\" value=\"")
            .text(value)
            .raw("\">");
    }
    form.raw("<input type=\"hidden\" name=\"nonce\" value=\"")
        .text(&nonce)
        .raw("\"><input type=\"hidden\" name=\"confirm\" value=\"yes\">")
        .raw("<button class=\"danger\">Yes, ")
        .text(&ask.op)
        .raw("</button>");
    if htmx {
        // Empties the flash (`checks.js`): the action has not run.
        form.raw("<button type=\"button\" class=\"secondary\" data-dismiss>Cancel</button>");
    }
    form.raw("</form>");
    if htmx {
        let mut h = Html::new();
        h.raw("<div id=\"flash\" hx-swap-oob=\"true\" class=\"error\">")
            .html(&question(ask))
            .raw(" ")
            .html(&ask.detail)
            .html(&form)
            .raw("</div>");
        return Ok(swap_none(super::html_response(StatusCode::OK, h)));
    }
    // `back` is the hub's own path, built from checked IDs and names.
    let mut main = Html::new();
    main.raw("<h1>Confirm</h1><p>")
        .html(&question(ask))
        .raw("</p>")
        .html(&ask.detail)
        .html(&form)
        .raw("<p><a href=\"")
        .text(&ask.back)
        .raw("\">Cancel</a></p>");
    Ok(super::page(layout("Confirm", &ask.back, auth, &main)))
}

/// `ask`'s question as markup.
fn question(ask: &Ask) -> Html {
    let mut h = Html::new();
    match &ask.what {
        std::borrow::Cow::Borrowed(markup) => h.raw(markup),
        std::borrow::Cow::Owned(text) => h.text(text),
    };
    h
}

/// An htmx refusal swaps in only its reason. `retry.js` uses that line to distinguish
/// the hub's 502, 503 or 504 responses from a gateway's.
pub(super) fn refused(htmx: bool, status: StatusCode, text: &str) -> Response<Body> {
    if !htmx {
        return super::message(status, text);
    }
    let mut h = Html::new();
    h.raw("<div id=\"flash\" hx-swap-oob=\"true\" class=\"error\">")
        .text(text)
        .raw("</div>");
    swap_none(super::html_response(status, h))
}

/// `resp` swapped out of band only: the page around the flash stays as it is.
pub(super) fn swap_none(mut resp: Response<Body>) -> Response<Body> {
    resp.headers_mut()
        .insert("hx-reswap", HeaderValue::from_static("none"));
    resp
}

/// A form posting `op` to `path`, by htmx or as a plain form. `path` is the hub's, built from
/// checked IDs and names.
pub(super) fn op_form(
    h: &mut Html,
    auth: &Auth,
    path: &str,
    op: &'static str,
    label: &'static str,
) {
    h.raw("<form method=\"post\" action=\"")
        .text(path)
        .raw("\" hx-post=\"")
        .text(path)
        .raw("\" hx-swap=\"none\">");
    csrf_field(h, auth);
    h.raw("<input type=\"hidden\" name=\"op\" value=\"")
        .raw(op)
        .raw("\"><button>")
        .raw(label)
        .raw("</button></form>");
}

/// The last action on something, in a line: who ran it, and that it is under way or how and
/// when it ended.
pub(super) fn action_line(h: &mut Html, action: Option<&Action>) {
    let Some(a) = action else {
        h.raw("-");
        return;
    };
    h.raw("<code>")
        .node(&a.command)
        .raw("</code> by ")
        .text(&a.by)
        .raw(", ");
    match &a.ended {
        None => {
            h.raw("running since ").html(&pages::at_html(a.started_at));
        }
        Some(e) => {
            h.raw(if e.ok {
                "succeeded"
            } else {
                "<span class=\"reason\">failed</span>"
            })
            .raw(", ended ")
            .html(&pages::at_html(e.at))
            .raw(": ")
            .node(&e.said);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dev::tests::{dev_workload, row};
    use super::*;

    #[test]
    fn an_environment_is_offered_what_it_can_take() {
        let ops = |r: &DevRow| dev_ops(r).into_iter().map(|(o, _)| o).collect::<Vec<_>>();
        assert_eq!(ops(&row("running", &[])), ["stop"]);
        assert_eq!(ops(&row("running", &["workspace-missing"])), ["stop"]);
        assert_eq!(ops(&row("stopped", &[])), ["start"]);
        // Starting or stopping: neither started nor removed.
        for status in ["starting", "stopping"] {
            let mut busy = row(status, &["workspace-missing"]);
            busy.deletable = Some(true);
            assert!(ops(&busy).is_empty(), "{status}");
            assert!(ops(&row(status, &[])).is_empty(), "{status}");
        }
        // Its workspace gone: nothing to start it in, and removed only where `vk` says
        // `vk delete` removes it whole.
        let mut gone = row("stopped", &["workspace-missing"]);
        assert!(ops(&gone).is_empty());
        gone.deletable = Some(true);
        assert_eq!(ops(&gone), ["gc"]);
        assert!(ops(&row("stopped", &["pinned"])) == ["start"]);
        // Never booted: `vk delete` would keep its directory, so it is not offered.
        let mut bare = row("never-booted", &["ephemeral"]);
        bare.workspace = None;
        assert!(ops(&bare).is_empty());
        assert!(dev_command(&bare, "gc").is_none());
        let (args, _) = dev_command(&row("stopped", &[]), "start").unwrap();
        assert_eq!(
            args,
            ["dev", "up", "--workspace=/src/app", "--environment=dev"].map(OsString::from)
        );
        // A value that starts with `-` stays joined to its option.
        let mut dashed = row("stopped", &[]);
        dashed.workspace = Some("-rf".into());
        dashed.environment = Some("--yes".into());
        let (args, _) = dev_command(&dashed, "start").unwrap();
        assert_eq!(
            args,
            ["dev", "up", "--workspace=-rf", "--environment=--yes"].map(OsString::from)
        );
        assert!(dev_command(&row("stopped", &[]), "gc").is_none());
        assert!(dev_command(&row("running", &[]), "start").is_none());
        // Stop and Remove use the listed state directory. A missing directory disables both.
        let mut running = row("running", &[]);
        let (args, _) = dev_command(&running, "stop").unwrap();
        assert_eq!(
            args,
            ["dev", "stop", "--state-dir=/s/app-1234"].map(OsString::from)
        );
        let (args, _) = dev_command(&gone, "gc").unwrap();
        assert_eq!(
            args,
            ["delete", "--yes", "--", "/s/app-1234"].map(OsString::from)
        );
        running.dir = None;
        gone.dir = None;
        assert!(dev_ops(&running).is_empty() && dev_command(&running, "stop").is_none());
        assert!(dev_ops(&gone).is_empty() && dev_command(&gone, "gc").is_none());
    }

    #[test]
    fn a_vm_is_offered_what_it_has_a_command_for() {
        let mut w = dev_workload();
        assert_eq!(key(&w), format!("vm/{}", w.id));
        assert_eq!(vm_ops(&w), [("stop", "Stop")]);
        assert_eq!(
            vm_command(&w, "stop").unwrap(),
            ["dev", "stop", "--state-dir=/s/app-1234"].map(OsString::from)
        );
        assert!(vm_command(&w, "reboot").is_none());
        // A dev environment whose state dir the list shows altered: nothing to stop it by,
        // and keyed by its ID.
        w.state_dir = "/s/app-12\u{fffd}34".into();
        assert!(vm_ops(&w).is_empty() && vm_command(&w, "stop").is_none());
        assert_eq!(key(&w), format!("vm/{}", w.id));
        w.kind = WorkloadKind::Run;
        // Its run is still named by its pid.
        assert_eq!(vm_ops(&w), [("stop", "Stop"), ("reboot", "Reboot")]);
        assert_eq!(
            vm_command(&w, "reboot").unwrap(),
            ["reboot", "--", "7"].map(OsString::from)
        );
        w.pid = None;
        // Named by its state dir only when the list shows it as it is.
        assert!(vm_ops(&w).is_empty());
        w.state_dir = "/s/app-1234".into();
        assert_eq!(
            vm_command(&w, "stop").unwrap(),
            ["stop", "--", "/s/app-1234"].map(OsString::from)
        );
        assert_eq!(key(&w), format!("vm/{}", w.id));
        w.kind = WorkloadKind::CiJob;
        assert!(vm_ops(&w).is_empty() && vm_command(&w, "stop").is_none());
    }

    /// With an absolute state directory, both pages keep the action across renames.
    /// Another VM can reuse the name safely.
    #[test]
    fn an_action_is_keyed_by_the_vm_not_its_name() {
        let mut w = dev_workload();
        let mut r = row("running", &[]);
        w.name = Some("app".into());
        let before = (key(&w), dev_key(&r));
        assert_eq!(before.0, before.1);
        w.name = Some("staging".into());
        r.name = "staging".into();
        assert_eq!((key(&w), dev_key(&r)), before);
        let mut reused = row("running", &[]);
        reused.dir = Some("/s/app-5678".into());
        assert_ne!(dev_key(&reused), before.0);
        r.dir = None;
        assert_eq!(dev_key(&r), "dev/staging");
    }

    /// A state base reached through a symlink must yield the registry's canonical VM key.
    #[test]
    fn an_action_is_keyed_alike_through_a_symlinked_state_base() {
        let tmp = std::env::temp_dir().join(format!("vk-hub-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let real = tmp.join("real");
        std::fs::create_dir_all(real.join("app-1234")).unwrap();
        std::os::unix::fs::symlink(&real, tmp.join("link")).unwrap();
        let canonical = std::fs::canonicalize(real.join("app-1234")).unwrap();
        let canonical = canonical.to_str().unwrap();
        let mut w = dev_workload();
        w.id = local::workload_id(canonical);
        w.state_dir = canonical.into();
        let mut r = row("running", &[]);
        r.dir = Some(tmp.join("link/app-1234").to_str().unwrap().into());
        assert_ne!(key(&w), dev_key(&r), "as listed, before it is resolved");
        r.key = Some(resolve_dev_key(&r));
        assert_eq!(key(&w), dev_key(&r));
        assert_eq!(
            r.dir.as_deref(),
            Some(tmp.join("link/app-1234").to_str().unwrap())
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn pid() -> Asked {
        vec![("pid", "7".into())]
    }

    fn question(session: &str, at: Instant) -> Question {
        Question {
            session: session.into(),
            path: "/vm/x/action".into(),
            op: "stop".into(),
            asked: vec![("pid".into(), "7".into())],
            at,
            answered: false,
        }
    }

    /// A question is answered once, by the session it was asked of, for what it asked, and
    /// only while it lives; one asked of another session, or answered about something else, is
    /// left to be answered. Answered again, it says so.
    #[test]
    fn a_question_is_answered_once_and_by_its_own_session() {
        let qs = Questions::new();
        let nonce = qs.ask(question("a", Instant::now())).unwrap();
        assert_eq!(
            qs.answer(&nonce, "b", "/vm/x/action", "stop", &pid(), true),
            Err(UNKNOWN)
        );
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/y/action", "stop", &pid(), true),
            Err(UNKNOWN)
        );
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "reboot", &pid(), true),
            Err(UNKNOWN)
        );
        // Asked about another, it stays to be answered.
        let other = vec![("pid", "8".to_string())];
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "stop", &other, true),
            Err(CHANGED)
        );
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "stop", &pid(), false),
            Err(CHANGED)
        );
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "stop", &pid(), true),
            Ok(())
        );
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "stop", &pid(), true),
            Err(ANSWERED)
        );
        // Answered, it says so even once what it acted on has changed.
        assert_eq!(
            qs.answer(&nonce, "a", "/vm/x/action", "stop", &other, false),
            Err(ANSWERED)
        );
        assert_eq!(
            qs.answer("nope", "a", "/vm/x/action", "stop", &pid(), true),
            Err(UNKNOWN)
        );
        let Some(long_ago) = Instant::now().checked_sub(QUESTION_LIFE) else {
            return;
        };
        let expired = qs.ask(question("a", long_ago)).unwrap();
        assert_eq!(
            qs.answer(&expired, "a", "/vm/x/action", "stop", &pid(), true),
            Err(UNKNOWN)
        );
        assert_eq!(qs.lock().len(), 1);
    }

    /// Questions taken for a hand-over come back, answered or not, with the time they had
    /// left; one with none left is not handed over.
    #[test]
    fn questions_are_handed_over_with_the_time_they_have_left() {
        let qs = Questions::new();
        let answered = qs.ask(question("a", Instant::now())).unwrap();
        qs.answer(&answered, "a", "/vm/x/action", "stop", &pid(), true)
            .unwrap();
        let earlier = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(Instant::now);
        let open = qs.ask(question("a", earlier)).unwrap();
        if let Some(long_ago) = Instant::now().checked_sub(QUESTION_LIFE) {
            qs.lock().insert("expired".into(), question("a", long_ago));
        }
        let handed = qs.take();
        assert!(qs.lock().is_empty());
        assert_eq!(handed.len(), 2);
        assert_eq!(handed[0].nonce, answered, "newest first");
        assert!(handed[0].answered && handed[0].asked.is_empty());
        assert!(!handed[1].answered);
        assert!(handed[1].left_ms <= (QUESTION_LIFE - Duration::from_secs(60)).as_millis() as u64);
        let back = Questions::new();
        back.restore(handed);
        assert_eq!(
            back.answer(&answered, "a", "/vm/x/action", "stop", &pid(), true),
            Err(ANSWERED)
        );
        assert_eq!(
            back.answer(&open, "a", "/vm/x/action", "stop", &pid(), true),
            Ok(())
        );
        let at = back.lock()[&open].at;
        assert!(
            at.elapsed() >= Duration::from_secs(59),
            "{:?}",
            at.elapsed()
        );
    }

    /// A question handed over lives for what it has left, at most [`QUESTION_LIFE`]; one with
    /// nothing left is not answerable.
    #[test]
    fn a_question_handed_over_lives_at_most_its_life() {
        let handed = |nonce: &str, left_ms| HandedQuestion {
            nonce: nonce.into(),
            session: "a".into(),
            path: "/vm/x/action".into(),
            op: "stop".into(),
            asked: vec![("pid".into(), "7".into())],
            answered: false,
            left_ms,
        };
        let qs = Questions::new();
        qs.restore(vec![handed("long", u64::MAX), handed("none", 0)]);
        assert!(qs.lock()["long"].at.elapsed() < QUESTION_LIFE);
        if Instant::now().checked_sub(QUESTION_LIFE).is_some() {
            assert_eq!(
                qs.answer("none", "a", "/vm/x/action", "stop", &pid(), true),
                Err(UNKNOWN)
            );
        }
        assert_eq!(
            qs.answer("long", "a", "/vm/x/action", "stop", &pid(), true),
            Ok(())
        );
    }

    /// Past [`MAX_QUESTIONS`], the oldest question goes first.
    #[test]
    fn the_oldest_question_goes_first() {
        let qs = Questions::new();
        let earlier = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let first = qs.ask(question("old", earlier)).unwrap();
        let rest: Vec<String> = (0..MAX_QUESTIONS)
            .map(|_| qs.ask(question("a", Instant::now())).unwrap())
            .collect();
        assert_eq!(qs.lock().len(), MAX_QUESTIONS);
        assert!(
            qs.answer(&first, "old", "/vm/x/action", "stop", &pid(), true)
                .is_err()
        );
        assert!(
            qs.answer(&rest[0], "a", "/vm/x/action", "stop", &pid(), true)
                .is_ok()
        );
    }
}
