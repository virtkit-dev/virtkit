//! `vk-hub local`: the hub for the one machine it is started on, run by the person whose VMs
//! they are — the role virt-manager plays for libvirt. There is no enrollment and no node:
//! the VMs come from `vk workloads --watch`, a `vk` child of the hub's that prints the list
//! each time it changes. The UI runs `vk` commands to read VM details and act on VMs. See
//! `docs/fleet-prototype.md`, "Local mode".
//!
//! **Why a child, not a library.** The list is `vk`'s to make — its registry, its locks, its
//! dev environments' state — and `vk-hub` is a separate binary that does not link `vk`. A
//! long-lived child keeps what is costly on its own cadence: it looks every couple of seconds,
//! which is a directory scan and a few small files, but measures what each VM holds — a walk
//! of every page table of every process — every half minute and as a VM appears. A command
//! run anew every few seconds would either measure every time or lose the readings it repeats
//! between measurements. The child's lines are the versioned [`WorkloadList`] of
//! `vk-hub-proto`, so the two binaries agree on the shape however they were built.
//!
//! **The name it is served under.** Browsers keep cookies apart by host, not by port, and a
//! developer's machine serves many things on loopback — the ports `vk dev` forwards among
//! them. The UI is served as `vk-<random>.localhost`, which Chromium and Firefox resolve to
//! loopback and whose cookies they keep off `localhost`, `127.0.0.1` and every other name.
//!
//! **A name for each start.** A cookie still reaches the same name on any port, and loopback
//! ports are anyone's. A name kept across starts would be learnt by whatever took the hub's
//! port while it was down, from the `Host` of the next request a browser sent there; that
//! program could then catch the cookie on another port under the same name, or — `.localhost`
//! being a secure context — leave a service worker on the hub's origin to answer in its place.
//! So the name and the port are drawn anew as the hub starts, and every session and unspent
//! sign-in link of the last run ends: the name reaches a browser only in a sign-in link, and
//! what was caught under an old one opens nothing. The port is bound on both `127.0.0.1` and
//! `::1` — Chromium tries `::1` first for a `.localhost` name, and Firefox falls back to it —
//! so nothing else listens under the name on the hub's own port, and a hub asked for a port
//! taken on either refuses to start.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use vk_hub_proto::{Workload, WorkloadList};

use crate::server::Hub;
use crate::store::{Db, Role};

/// The admin socket `vk-hub local login` reaches the running hub through, in its state dir.
pub const ADMIN_SOCKET: &str = "admin.sock";

/// How long the sign-in link printed at startup stays valid.
const STARTUP_LINK_TTL: Duration = Duration::from_secs(3600);

/// The longest line `vk workloads` may print: the list is bounded to 256 KiB, and its memory
/// figures add a few dozen bytes a workload.
const MAX_LINE: u64 = 1 << 20;

/// How long a failing `vk workloads` waits before it is started again, at most.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// What `vk-hub local` was asked for.
pub struct Options {
    pub state_dir: Option<PathBuf>,
    /// `None`, or `Some(0)`, for one the system picks.
    pub port: Option<u16>,
    pub open_browser: bool,
    pub vk: Option<PathBuf>,
}

/// `$XDG_STATE_HOME/virtkit/hub-local`, else `~/.local/state/virtkit/hub-local`: apart from
/// any fleet hub's data, so the two never share a database.
pub fn state_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("virtkit/hub-local"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_STATE_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".local/state/virtkit/hub-local"))
}

/// The `vk` to run, as an absolute path, so every command the hub runs is the same binary
/// whatever its working directory: `asked`, else the one installed beside this `vk-hub`, as
/// `build.sh` ships them, else the first `vk` on PATH. A symlink is kept as it is, so a `vk`
/// updated in place behind one is the one run.
fn vk_binary(asked: Option<PathBuf>) -> Result<PathBuf> {
    let beside = || {
        std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.join("vk")))
            .filter(|vk| vk.is_file())
    };
    let vk = match asked.or_else(beside) {
        // A bare name is looked up as a shell would; a path is taken as it is.
        Some(vk) if vk.components().count() > 1 => vk,
        named => {
            let name = named.unwrap_or_else(|| PathBuf::from("vk"));
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .filter(|dir| dir.is_absolute())
                .map(|dir| dir.join(&name))
                .find(|vk| is_executable(vk))
                .with_context(|| {
                    format!(
                        "no {} on PATH; name the vk to run with --vk",
                        name.display()
                    )
                })?
        }
    };
    let vk = std::path::absolute(&vk).with_context(|| format!("resolving {}", vk.display()))?;
    if !is_executable(&vk) {
        bail!("{} is not an executable file", vk.display());
    }
    Ok(vk)
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The name the UI is served under, `vk-<16 hex digits>.localhost`, drawn anew on every start.
fn host_name() -> Result<String> {
    Ok(format!("vk-{}.localhost", crate::random_hex(8)?))
}

/// How many ports are drawn, at most, before one free on both loopback addresses is found.
const PORT_DRAWS: usize = 16;

/// Listen on the UI's port on `127.0.0.1` and `::1`: `asked`, else one the system picks.
/// Returns the port and its listeners — one alone where the host has no `::1`.
fn bind_port(asked: Option<u16>) -> Result<(u16, Vec<TcpListener>)> {
    match asked.filter(|&port| port != 0) {
        Some(port) => bind_loopback(port).map_err(|(addr, e)| {
            let in_use = e.kind() == std::io::ErrorKind::AddrInUse;
            let err = anyhow::Error::new(e).context(format!("binding {addr}"));
            if in_use {
                err.context(format!(
                    "port {port} is taken: by another vk-hub local, or by a program that could \
                     catch your session's cookie on it — stop it, or leave out --port"
                ))
            } else {
                err
            }
        }),
        None => draw_port(),
    }
}

/// A port the system picks that is free on both loopback addresses.
fn draw_port() -> Result<(u16, Vec<TcpListener>)> {
    let mut last = None;
    for _ in 0..PORT_DRAWS {
        match bind_loopback(0) {
            Ok(bound) => return Ok(bound),
            // Free on 127.0.0.1 and taken on ::1: draw again.
            Err((addr, e)) if e.kind() == std::io::ErrorKind::AddrInUse && addr.is_ipv6() => {
                last = Some((addr, e));
            }
            Err((addr, e)) => return Err(e).with_context(|| format!("binding {addr}")),
        }
    }
    let (addr, e) = last.context("no port drawn")?;
    Err(e).with_context(|| format!("binding {addr}, after {PORT_DRAWS} ports taken on ::1"))
}

/// Listen on `port` — or one the system picks, for `0` — on `127.0.0.1`, then on the same
/// port on `::1` unless the host has no `::1`. Fails with the address that could not be bound.
fn bind_loopback(port: u16) -> Result<(u16, Vec<TcpListener>), (SocketAddr, std::io::Error)> {
    let v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    let first = crate::server::listen(v4).map_err(|e| (v4, e))?;
    let port = first.local_addr().map_err(|e| (v4, e))?.port();
    let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
    match crate::server::listen(v6) {
        Ok(second) => Ok((port, vec![first, second])),
        // No IPv6, or no ::1: a browser has nothing to try there either.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
            ) =>
        {
            Ok((port, vec![first]))
        }
        Err(e) => Err((v6, e)),
    }
}

/// This machine's latest VM list, the `vk` that produces it, and the UI's actions.
pub struct Local {
    pub vk: PathBuf,
    listing: Mutex<Listing>,
    /// Latest running or completed action by VM ID, or by environment name if the dev
    /// listing supplies no absolute state directory.
    actions: Mutex<HashMap<String, Action>>,
    /// Where actions' output goes while they run ([`ACTION_LOGS`]).
    logs: PathBuf,
    /// Fail every action's start line, as a full disk would.
    #[cfg(test)]
    pub refuse_audits: std::sync::atomic::AtomicBool,
    /// Tests can end [`TERM_GRACE`] when the SIGTERM trap writes to this file, giving
    /// the group time to handle the signal under load.
    #[cfg(test)]
    pub grace_ends_at: Mutex<Option<PathBuf>>,
}

/// A `vk` command the UI ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// As a shell would take it: `vk stop -- 4242`.
    pub command: String,
    /// The session's principal.
    pub by: String,
    pub started_at: u64,
    /// `None` while it runs.
    pub ended: Option<Ended>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    pub at: u64,
    pub ok: bool,
    /// How it ended, with the last line it printed.
    pub said: String,
}

/// The VMs as last listed, or why there is no list.
#[derive(Clone, Debug, PartialEq)]
pub enum Listing {
    /// `vk workloads` has not answered yet.
    Waiting,
    Listed(WorkloadList),
    /// `vk workloads` failed or ended; the hub starts it again.
    Failed(String),
}

impl Local {
    /// The machine's VMs, read and acted on with `vk`, actions' output going to `logs`.
    pub fn new(vk: PathBuf, logs: PathBuf) -> Self {
        Local {
            vk,
            listing: Mutex::new(Listing::Waiting),
            actions: Mutex::new(HashMap::new()),
            logs,
            #[cfg(test)]
            refuse_audits: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            grace_ends_at: Mutex::new(None),
        }
    }

    /// The VMs as last listed.
    pub fn listing(&self) -> Listing {
        self.lock().clone()
    }

    /// Replace the listing, telling the pages when it changed.
    pub fn set_listing(&self, listing: Listing, hub: &Hub) {
        let changed = {
            let mut held = self.lock();
            let changed = *held != listing;
            *held = listing;
            changed
        };
        if changed {
            hub.touch();
        }
    }

    /// The workload listed as `id`, with what it holds.
    pub fn workload(&self, id: &str) -> Option<(Workload, Option<u64>)> {
        match &*self.lock() {
            Listing::Listed(list) => list
                .workloads
                .iter()
                .find(|w| w.id == id)
                .map(|w| (w.clone(), list.mem_bytes.get(id).copied())),
            _ => None,
        }
    }

    /// The last action on `key`.
    pub fn action(&self, key: &str) -> Option<Action> {
        self.lock_actions().get(key).cloned()
    }

    /// Run `vk args` in the background as `by`'s action on `key`, unless one is under way on
    /// it, and return the command as it is shown. `about` names what it acts on in the audit
    /// log. Nothing runs until its start is written there, and its end is written as it ends.
    /// Should the hub's runtime go down first, or the task following it fail, the action is
    /// marked ended and a line says it was not followed to its end; the command runs on
    /// ([`Local::run_action`]). A hub killed by a signal writes no such line.
    pub async fn start(
        self: &Arc<Self>,
        hub: &Arc<Hub>,
        key: &str,
        about: String,
        args: Vec<OsString>,
        timeout: Duration,
        by: &str,
    ) -> Result<String, NotStarted> {
        let command = shown(&args);
        let previous = {
            let mut actions = self.lock_actions();
            if actions.get(key).is_some_and(|a| a.ended.is_none()) {
                return Err(NotStarted::Busy);
            }
            actions.insert(
                key.to_string(),
                Action {
                    command: command.clone(),
                    by: by.to_string(),
                    started_at: crate::now_secs(),
                    ended: None,
                },
            )
        };
        let (local, hub, key, by, shown) = (
            self.clone(),
            hub.clone(),
            key.to_string(),
            by.to_string(),
            command.clone(),
        );
        let (begun, begin) = tokio::sync::oneshot::channel();
        // Its own task from here, so a request that goes away leaves neither the key held nor
        // an audited start unrun.
        tokio::spawn(async move {
            let line = format!("{by} ran `{shown}` on {about}");
            let written = if local.audits_refused() {
                Err(anyhow::anyhow!("refused"))
            } else {
                audit(&hub, &by, line).await
            };
            if let Err(e) = written {
                eprintln!("vk-hub: writing the audit log: {e:#}");
                let mut actions = local.lock_actions();
                match previous {
                    Some(previous) => actions.insert(key, previous),
                    None => actions.remove(&key),
                };
                let _ = begun.send(Err(NotStarted::Unaudited));
                return;
            }
            // The request may have gone; the action goes on.
            let _ = begun.send(Ok(()));
            hub.touch();
            let mut unended = Unended {
                local: local.clone(),
                hub: hub.clone(),
                key: key.clone(),
                by: by.clone(),
                what: Some(format!("`{shown}` on {about}")),
            };
            let argv: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
            let (ok, said) = match local.run_action(&argv, timeout).await {
                Ok(ran) => {
                    let said = match ran.last {
                        Some(line) => format!("{}: {line}", ran.status),
                        None => ran.status,
                    };
                    (ran.ok, said)
                }
                Err(e) => (false, clip(&format!("{e:#}"), MAX_SAID)),
            };
            let event = format!(
                "`{shown}` on {about} {} ({said})",
                if ok { "succeeded" } else { "failed" }
            );
            local.end(&key, ok, said);
            if let Err(e) = audit(&hub, &by, event).await {
                eprintln!("vk-hub: writing the audit log: {e:#}");
            }
            unended.what = None;
            hub.touch();
        });
        match begin.await {
            Ok(Ok(())) => Ok(command),
            Ok(Err(why)) => Err(why),
            // Dropped unsent only as the runtime goes down.
            Err(_) => Err(NotStarted::Unaudited),
        }
    }

    /// Mark the action under way on `key` ended, if it is not already.
    fn end(&self, key: &str, ok: bool, said: String) {
        if let Some(action) = self.lock_actions().get_mut(key)
            && action.ended.is_none()
        {
            action.ended = Some(Ended {
                at: crate::now_secs(),
                ok,
                said,
            });
        }
    }

    #[cfg(not(test))]
    fn audits_refused(&self) -> bool {
        false
    }

    #[cfg(test)]
    fn audits_refused(&self) -> bool {
        self.refuse_audits
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lock_actions(&self) -> std::sync::MutexGuard<'_, HashMap<String, Action>> {
        // Entries replaced whole: nothing half-written for a panic to leave behind.
        self.actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Listing> {
        // Replaced whole: nothing half-written for a panic to leave behind.
        self.listing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Why [`Local::start`] ran nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStarted {
    /// An action on the same thing is under way.
    Busy,
    /// Its start could not be written to the audit log.
    Unaudited,
}

/// The most of the line an action ended with that is kept, in characters.
const MAX_SAID: usize = 200;

/// `s`, cut to `max` characters with an ellipsis.
fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_string(),
    }
}

/// `vk args` as a shell would take it back: an argument of anything but `[A-Za-z0-9._/=:-]`
/// single-quoted. Shown, never run; a byte that is not UTF-8 shows as `U+FFFD`.
fn shown(args: &[OsString]) -> String {
    let mut line = String::from("vk");
    for arg in args {
        let arg = arg.to_string_lossy();
        line.push(' ');
        let plain = !arg.is_empty()
            && arg.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'=' | b':' | b'-')
            });
        if plain {
            line.push_str(&arg);
        } else {
            line.push('\'');
            line.push_str(&arg.replace('\'', r"'\''"));
            line.push('\'');
        }
    }
    line
}

/// Mark an unfinished action ended if runtime shutdown or task failure drops its monitor.
/// With `what` still set, write the audit entry synchronously: drop cannot await it.
struct Unended {
    local: Arc<Local>,
    hub: Arc<Hub>,
    key: String,
    by: String,
    /// The action, as the audit log names it.
    what: Option<String>,
}

impl Drop for Unended {
    fn drop(&mut self) {
        let Some(what) = self.what.take() else {
            return;
        };
        let why = if std::thread::panicking() {
            "not followed to its end: the hub failed while following it, and it may still run"
        } else {
            "not followed to its end: the hub stopped while it ran, and it runs on"
        };
        self.local.end(&self.key, false, why.to_string());
        if let Err(e) = self
            .hub
            .db
            .audit(&self.by, &format!("{what} {why}"), crate::now_secs())
        {
            eprintln!("vk-hub: writing the audit log: {e:#}");
        }
        self.hub.touch();
    }
}

/// Write an audit line off the runtime.
pub(crate) async fn audit(hub: &Arc<Hub>, actor: &str, event: String) -> Result<()> {
    let (hub, actor) = (hub.clone(), actor.to_string());
    tokio::task::spawn_blocking(move || hub.db.audit(&actor, &event, crate::now_secs()))
        .await
        .context("writing the audit log")?
}

/// The most of a command's stdout kept, from the end [`Keep`] says: a view shows it whole, and
/// what the views run prints well below it.
const MAX_STDOUT: usize = 256 * 1024;

/// The most of its stderr kept, from its end, where a command says why it failed.
const MAX_STDERR: usize = 64 * 1024;

/// How long its output is still read once it has ended, for what a process it left behind
/// holding the pipes still prints.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// What a `vk` command printed, and how it ended.
pub struct Output {
    pub ok: bool,
    /// How it ended, as `exit status: 1` or `killed after 20s`, and whether its stdout was cut.
    pub status: String,
    /// Whether more of its stdout was printed than is kept.
    pub cut: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Which end of a command's stdout is kept past [`MAX_STDOUT`]: the start of a report, the
/// end of a log.
#[derive(Clone, Copy, Debug)]
pub enum Keep {
    Head,
    Tail,
}

impl Local {
    /// Run `vk` with `args`, its stdin closed, for at most `timeout`, in a process group of its
    /// own, killed whole once it ends — the command and whatever it started. [`MAX_STDOUT`] of
    /// its stdout is kept, from the end `stdout` says, and its stderr's last [`MAX_STDERR`],
    /// the rest read and dropped so it is never left blocked on a full pipe. What `vk` prints
    /// is the host's: a page shows it through [`crate::ui::html::Html::output`].
    pub async fn run(&self, args: &[&OsStr], timeout: Duration, stdout: Keep) -> Result<Output> {
        self.run_until(args, tokio::time::sleep(timeout), timeout, stdout)
            .await
    }

    /// [`Local::run`], timing out when `deadline` completes so tests can use an event.
    /// `timeout` only labels the status.
    async fn run_until(
        &self,
        args: &[&OsStr],
        deadline: impl std::future::Future<Output = ()>,
        timeout: Duration,
        stdout: Keep,
    ) -> Result<Output> {
        let mut child = tokio::process::Command::new(&self.vk)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // Its own group: killed with what it started, and out of reach of the signals a
            // terminal sends the hub's.
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("running {}", self.vk.display()))?;
        // Killed as this returns, or as the page waiting on it goes away: nothing the command
        // left behind outlives it.
        let group = child
            .id()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .map(GroupKill);
        let mut out_pipe = child.stdout.take().context("taking the child's stdout")?;
        let mut err_pipe = child.stderr.take().context("taking the child's stderr")?;
        let mut out = match stdout {
            Keep::Head => Kept::head(MAX_STDOUT),
            Keep::Tail => Kept::tail(MAX_STDOUT),
        };
        let mut err = Kept::tail(MAX_STDERR);
        let (status, cut_short) = {
            let reading = async {
                let (a, b) =
                    tokio::join!(pump(&mut out_pipe, &mut out), pump(&mut err_pipe, &mut err));
                a.and(b)
            };
            tokio::pin!(reading);
            tokio::pin!(deadline);
            // Read as it runs, and waited for at once: its end is not its pipes' end, which a
            // process it left behind may hold for as long as it lives.
            let mut read = None;
            let status = loop {
                tokio::select! {
                    status = child.wait() => break Some(status.context("waiting for it")?),
                    r = &mut reading, if read.is_none() => read = Some(r),
                    () = &mut deadline => break None,
                }
            };
            if status.is_none() {
                if let Some(group) = &group {
                    group.kill();
                }
                let _ = tokio::time::timeout(DRAIN_GRACE, child.wait()).await;
            }
            if read.is_none() {
                read = tokio::time::timeout(DRAIN_GRACE, &mut reading).await.ok();
            }
            match read {
                Some(Err(e)) => return Err(e).context("reading its output"),
                Some(Ok(())) => (status, false),
                None => (status, true),
            }
        };
        drop(group);
        let ok = status.is_some_and(|s| s.success());
        let mut status = match status {
            Some(status) => status.to_string(),
            None => format!(
                "killed after {}",
                crate::human_duration(Duration::from_secs(timeout.as_secs()))
            ),
        };
        if cut_short {
            status.push_str(", its output cut short: a process it left running held it");
        }
        // Shown, never parsed: a byte that is not UTF-8 reads as a terminal would show it.
        let (stdout, cut) = out.into_text();
        if cut {
            status.push_str(&format!(" ({})", cut_note()));
        }
        Ok(Output {
            ok,
            status,
            cut,
            stdout,
            stderr: err.into_text().0,
        })
    }
}

/// What a command's [`Output::status`] adds when its stdout was cut.
pub fn cut_note() -> String {
    format!("output cut at {} KiB", MAX_STDOUT / 1024)
}

/// A process group, killed whole as this is dropped.
struct GroupKill(libc::pid_t);

impl GroupKill {
    fn kill(&self) {
        signal_group(self.0, libc::SIGKILL);
    }
}

impl Drop for GroupKill {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Where an action's output goes while it runs, in the hub's state dir.
pub const ACTION_LOGS: &str = "actions";

/// How long a group sent SIGTERM has before what is left of it is killed: more than `vk stop`
/// waits on a guest to power off.
#[cfg(not(test))]
const TERM_GRACE: Duration = Duration::from_secs(120);
#[cfg(test)]
const TERM_GRACE: Duration = Duration::from_secs(1);

/// The most an action's log grows to before it is emptied, its end kept aside.
const MAX_LOG: u64 = 1 << 20;

/// How much of the end of an action's log is read for its last line.
const LOG_TAIL: usize = 64 * 1024;

/// How often an action's log is checked against [`MAX_LOG`].
const LOG_CHECK: Duration = Duration::from_secs(1);

/// How an action's command ended.
struct Ran {
    ok: bool,
    /// As `exit status: 1`, or how it was ended past its time limit.
    status: String,
    /// The last line it printed, if any.
    last: Option<String>,
}

impl Local {
    /// Run `vk args` as an action, its stdin closed, for at most `timeout`, in a process group
    /// of its own. Its stdout and stderr go to a log of its own under [`Local::logs`], not to
    /// pipes the hub holds, so a hub that goes away leaves it writing on unharmed; the log is
    /// removed as this returns, its last line read. Past `timeout` the group is sent SIGTERM,
    /// which `vk` tears a run down on, and what is left of it SIGKILL [`TERM_GRACE`] later.
    /// What a command that exits started in the background is left running, as a shell
    /// leaves it, and writes on to the removed log.
    async fn run_action(&self, args: &[&OsStr], timeout: Duration) -> Result<Ran> {
        #[cfg(not(test))]
        let grace = || tokio::time::sleep(TERM_GRACE);
        #[cfg(test)]
        let grace = || self.test_grace();
        self.run_action_until(args, tokio::time::sleep(timeout), timeout, grace)
            .await
    }

    /// [`TERM_GRACE`], or until [`Local::grace_ends_at`] is written to when a test set it.
    #[cfg(test)]
    fn test_grace(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        match self.grace_ends_at.lock().unwrap().clone() {
            Some(path) => Box::pin(tests::written(path)),
            None => Box::pin(tokio::time::sleep(TERM_GRACE)),
        }
    }

    /// Like [`Local::run_action`], but tests can use events for both deadlines. When
    /// `deadline` completes, send SIGTERM and start `grace`. Kill any remaining group
    /// members when it ends. `timeout` and [`TERM_GRACE`] only label the status.
    async fn run_action_until<G: std::future::Future<Output = ()>>(
        &self,
        args: &[&OsStr],
        deadline: impl std::future::Future<Output = ()>,
        timeout: Duration,
        grace: impl FnOnce() -> G,
    ) -> Result<Ran> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        match std::fs::DirBuilder::new().mode(0o700).create(&self.logs) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(e).with_context(|| format!("creating {}", self.logs.display()));
            }
            _ => {}
        }
        let path = self.logs.join(format!("{}.log", crate::random_hex(8)?));
        let log = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("creating {}", path.display()))?;
        let _remove = Removed(path);
        let mut child = tokio::process::Command::new(&self.vk)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().context("sharing its log")?)
            .stderr(log.try_clone().context("sharing its log")?)
            // Its own group: signalled with what it started, and out of reach of the signals a
            // terminal sends the hub's.
            .process_group(0)
            .spawn()
            .with_context(|| format!("running {}", self.vk.display()))?;
        let pgid = child
            .id()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .context("reading its pid")?;
        let mut aside = Vec::new();
        tokio::pin!(deadline);
        let mut check = tokio::time::interval(LOG_CHECK);
        let status = loop {
            tokio::select! {
                status = child.wait() => break Some(status.context("waiting for it")?),
                _ = check.tick() => bound(&log, &mut aside),
                () = &mut deadline => break None,
            }
        };
        let (ok, status) = match status {
            Some(status) => (status.success(), status.to_string()),
            None => {
                let after = crate::human_duration(Duration::from_secs(timeout.as_secs()));
                signal_group(pgid, libc::SIGTERM);
                let grace = grace();
                tokio::pin!(grace);
                let mut graced = false;
                let ended = tokio::select! {
                    status = child.wait() => Some(status),
                    () = &mut grace => {
                        graced = true;
                        None
                    }
                };
                // What is left of the group, the command or what it started, has the rest of
                // the grace to tear down before it is killed.
                while !graced && group_alive(pgid) {
                    tokio::select! {
                        () = &mut grace => graced = true,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
                if group_alive(pgid) {
                    signal_group(pgid, libc::SIGKILL);
                }
                let status = match ended {
                    Some(Ok(status)) => format!("terminated after {after}, then {status}"),
                    _ => {
                        let _ = tokio::time::timeout(LOG_CHECK, child.wait()).await;
                        format!(
                            "terminated after {after}, then killed {} later",
                            crate::human_duration(TERM_GRACE)
                        )
                    }
                };
                (false, status)
            }
        };
        Ok(Ran {
            ok,
            status,
            last: last_line(&log, aside),
        })
    }
}

/// Empty `log` once it has grown past [`MAX_LOG`], its end kept in `aside`. The command
/// appends, so it writes on from the start; what it writes between the read and the cut is
/// lost.
fn bound(log: &std::fs::File, aside: &mut Vec<u8>) {
    if log.metadata().is_ok_and(|m| m.len() > MAX_LOG) {
        *aside = tail(log);
        if let Err(e) = log.set_len(0) {
            eprintln!("vk-hub: emptying an action's log: {e}");
        }
    }
}

/// The last [`LOG_TAIL`] bytes of `log`.
fn tail(log: &std::fs::File) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    let len = log.metadata().map_or(0, |m| m.len());
    let from = len.saturating_sub(LOG_TAIL as u64);
    let mut bytes = vec![0; usize::try_from(len - from).unwrap_or(0)];
    match log.read_at(&mut bytes, from) {
        Ok(n) => bytes.truncate(n),
        Err(_) => bytes.clear(),
    }
    bytes
}

/// The last line `log` holds, after what was kept `aside` as it was emptied, cut to
/// [`MAX_SAID`].
fn last_line(log: &std::fs::File, mut aside: Vec<u8>) -> Option<String> {
    aside.extend(tail(log));
    String::from_utf8_lossy(&aside)
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| clip(l, MAX_SAID))
}

/// Remove what an earlier hub's actions left in `dir`: logs a hub that was killed could not.
/// An action still running writes on to its removed log.
pub fn clear_action_logs(dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => return eprintln!("vk-hub: reading {}: {e}", dir.display()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|x| x == "log")
            && let Err(e) = std::fs::remove_file(&path)
        {
            eprintln!("vk-hub: removing {}: {e}", path.display());
        }
    }
}

/// A file removed as this is dropped.
struct Removed(PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("vk-hub: removing {}: {e}", self.0.display());
        }
    }
}

fn signal_group(pgid: libc::pid_t, signal: libc::c_int) {
    // SAFETY: a plain syscall. The ID is the group's for as long as any of it lives, and one
    // left empty is handed out again only once the kernel has cycled through the others.
    unsafe { libc::kill(-pgid, signal) };
}

/// Whether any process is left in group `pgid`.
fn group_alive(pgid: libc::pid_t) -> bool {
    // SAFETY: as in `signal_group`; signal 0 only checks.
    let alive = unsafe { libc::kill(-pgid, 0) } == 0;
    alive || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// What is kept of a stream: its first bytes, or its last.
struct Kept {
    bytes: Vec<u8>,
    cap: usize,
    from_end: bool,
    /// Whether any byte was dropped.
    cut: bool,
}

impl Kept {
    fn head(cap: usize) -> Self {
        Kept {
            bytes: Vec::new(),
            cap,
            from_end: false,
            cut: false,
        }
    }

    fn tail(cap: usize) -> Self {
        Kept {
            bytes: Vec::new(),
            cap,
            from_end: true,
            cut: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if self.from_end {
            self.bytes.extend_from_slice(chunk);
            // Cut down in bulk, so each byte is moved a bounded number of times.
            if self.bytes.len() > 2 * self.cap {
                self.bytes.drain(..self.bytes.len() - self.cap);
                self.cut = true;
            }
        } else {
            let room = self.cap.saturating_sub(self.bytes.len());
            self.cut |= chunk.len() > room;
            self.bytes
                .extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
    }

    /// What was kept, decoded lossily, and whether any of the stream was dropped. A cut
    /// through a character drops the rest of it rather than showing it as `U+FFFD`, and the
    /// text is at most the cap long, however many bytes decode to a wider `U+FFFD`.
    fn into_text(mut self) -> (String, bool) {
        if self.bytes.len() > self.cap {
            self.bytes.drain(..self.bytes.len() - self.cap);
            self.cut = true;
        }
        if self.cut {
            if self.from_end {
                let torn = self
                    .bytes
                    .iter()
                    .take(3)
                    .take_while(|&&b| continuation(b))
                    .count();
                self.bytes.drain(..torn);
            } else {
                let keep = self.bytes.len() - torn_end(&self.bytes);
                self.bytes.truncate(keep);
            }
        }
        let mut text = String::from_utf8_lossy(&self.bytes).into_owned();
        if text.len() > self.cap {
            self.cut = true;
            if self.from_end {
                let start = (text.len() - self.cap..text.len())
                    .find(|&i| text.is_char_boundary(i))
                    .unwrap_or(text.len());
                text.drain(..start);
            } else {
                let end = (0..=self.cap)
                    .rev()
                    .find(|&i| text.is_char_boundary(i))
                    .unwrap_or(0);
                text.truncate(end);
            }
        }
        (text, self.cut)
    }
}

/// Whether `b` continues a UTF-8 sequence rather than begins one.
fn continuation(b: u8) -> bool {
    b & 0xc0 == 0x80
}

/// How many bytes at the end of `bytes` begin a UTF-8 sequence they do not finish.
fn torn_end(bytes: &[u8]) -> usize {
    for (back, &b) in bytes.iter().rev().take(4).enumerate() {
        if !continuation(b) {
            let len = match b {
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 1,
            };
            return if len > back + 1 { back + 1 } else { 0 };
        }
    }
    0
}

/// Read `r` to its end into `kept`.
async fn pump(r: &mut (impl tokio::io::AsyncRead + Unpin), kept: &mut Kept) -> std::io::Result<()> {
    let mut buf = vec![0; 16 * 1024];
    loop {
        match r.read(&mut buf).await? {
            0 => return Ok(()),
            n => kept.push(&buf[..n]),
        }
    }
}

/// Keep `local`'s listing current from `vk workloads --watch` for as long as the hub runs,
/// starting it again, with a backoff, whenever it ends.
pub async fn watch(local: Arc<Local>, hub: Arc<Hub>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let why = match follow(&local, &hub).await {
            Ok(()) => "ended".to_string(),
            Err(e) => format!("{e:#}"),
        };
        eprintln!("vk-hub: `{} workloads --watch`: {why}", local.vk.display());
        local.set_listing(Listing::Failed(why), &hub);
        if started.elapsed() > MAX_BACKOFF * 2 {
            backoff = Duration::from_secs(1);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Run `vk workloads --watch` and take each list it prints, until it ends.
async fn follow(local: &Local, hub: &Hub) -> Result<()> {
    let mut child = tokio::process::Command::new(&local.vk)
        .args(["workloads", "--watch"])
        // Held open for as long as lists are wanted: its end is the child's signal to go,
        // even when it has nothing to print and so no write to fail.
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("running {}", local.vk.display()))?;
    let _stdin = child.stdin.take();
    let stdout = child.stdout.take().context("taking the child's stdout")?;
    let mut lines = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut lines)
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)
            .await
            .context("reading its output")?;
        if n == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            bail!("it printed a line longer than {MAX_LINE} bytes");
        }
        let list = parse(&line)?;
        local.set_listing(Listing::Listed(list), hub);
    }
    let status = child.wait().await.context("waiting for it")?;
    bail!("it exited ({status})")
}

/// One line of `vk workloads`, refused when it is of a version this build cannot read.
fn parse(line: &[u8]) -> Result<WorkloadList> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let version: Version =
        serde_json::from_slice(line).context("it printed something other than a list")?;
    if version.version != vk_hub_proto::WORKLOADS_VERSION {
        bail!(
            "it prints list version {}, and this vk-hub reads version {} — run the vk built with \
             it (--vk)",
            version.version,
            vk_hub_proto::WORKLOADS_VERSION
        );
    }
    let mut list: WorkloadList =
        serde_json::from_slice(line).context("it printed a list this vk-hub cannot read")?;
    list.workloads.truncate(vk_hub_proto::MAX_WORKLOADS);
    // Apply the fleet hub's VM name validation to the local list.
    for w in &mut list.workloads {
        if w.name
            .as_deref()
            .is_some_and(|n| !vk_hub_proto::is_vm_name(n))
        {
            w.name = None;
        }
    }
    Ok(list)
}

/// `vk-hub local`: serve this machine's VMs until the process ends.
pub async fn serve(opts: Options) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let state = match opts.state_dir {
        Some(dir) => dir,
        None => state_dir()?,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .with_context(|| format!("creating {}", state.display()))?;
    let vk = vk_binary(opts.vk)?;
    let name = host_name()?;
    // Opened first: a second hub on this state dir stops at its lock, before it binds.
    let db = Arc::new(Db::open(&state.join("hub.db"))?);
    let (port, listeners) = bind_port(opts.port)?;
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let actor = format!("uid {}", unsafe { libc::geteuid() });
    let now = crate::now_secs();
    end_access(&db, now)?;
    let origin = format!("http://{name}:{port}");
    let hub = Arc::new(Hub::new(db, Some(origin.clone())));
    let admin = crate::admin::bind(&state.join(ADMIN_SOCKET))?;
    tokio::spawn(crate::admin::serve(admin, hub.clone()));
    eprintln!("vk-hub: running {}", vk.display());
    let logs = state.join(ACTION_LOGS);
    clear_action_logs(&logs);
    let local = Arc::new(Local::new(vk, logs));
    tokio::spawn(watch(local.clone(), hub.clone()));

    let (token, _) = hub
        .db
        .create_login(Role::Operator, STARTUP_LINK_TTL, &actor, now)?;
    let link = format!("{origin}{}?t={token}", crate::ui::LOGIN_PATH);
    let page = state.join(OPEN_PAGE);
    // One left by a hub that did not live to remove it holds a spent link.
    let _ = std::fs::remove_file(&page);
    eprintln!(
        "vk-hub: serving this machine's VMs at {origin}/ on {} (state in {})",
        listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .map(|a| a.ip().to_string())
            .collect::<Vec<_>>()
            .join(" and "),
        state.display()
    );
    // The link is a credential: printed to a terminal, or where asked for with --no-browser,
    // but not into a log that keeps the hub's stderr.
    let print_link = !opts.open_browser || std::io::stderr().is_terminal();
    let hint = if print_link {
        ""
    } else {
        "; `vk-hub local login` prints a sign-in link"
    };
    let by_hand = if print_link {
        eprintln!(
            "vk-hub: sign in within {} with this single-use link; `vk-hub local login` prints \
             another:\n\n    {link}\n",
            crate::human_duration(STARTUP_LINK_TTL)
        );
        "the link above"
    } else {
        "one `vk-hub local login` prints"
    };
    if opts.open_browser && open_browser(&page, &link, hint) {
        eprintln!(
            "vk-hub: opening a sign-in link in the browser; one that cannot read {} — a snap's, \
             kept out of hidden directories — shows an error instead: open {by_hand} by hand.\n",
            page.display()
        );
        tokio::spawn(remove_later(page, OPEN_PAGE_LIFE));
    }
    let ui = Arc::new(crate::ui::Ui::local(hub, &origin, local));
    let mut served = tokio::task::JoinSet::new();
    for listener in listeners {
        served.spawn(crate::ui::serve(listener, None, ui.clone()));
    }
    // Each serves until the process ends; the first to stop ends the hub.
    match served.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(e)) => Err(e).context("serving the UI"),
        None => bail!("nothing to serve on"),
    }
}

/// The page, in the state dir, that the browser is opened on.
const OPEN_PAGE: &str = "open.html";

/// How long that page is kept: long enough for a browser to start and read it, and short, as
/// it holds the link until the link is spent or expires.
const OPEN_PAGE_LIFE: Duration = Duration::from_secs(60);

/// Open `link` in the desktop's browser, as Jupyter does: through `page`, in the private state
/// directory, which moves on to it, so the token is never in a command line another local
/// user can read. Returns whether `xdg-open` was started; `hint`, said when it was not, says
/// where else a link comes from.
fn open_browser(page: &Path, link: &str, hint: &str) -> bool {
    if let Err(e) = vk_fs::write_atomic(page, open_page(link).as_bytes(), 0o600) {
        eprintln!(
            "vk-hub: not opening a browser: writing {}: {e:#}{hint}",
            page.display()
        );
        return false;
    }
    let spawned = std::process::Command::new("xdg-open")
        .arg(page)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn();
    match spawned {
        // Reaped off the runtime; its own failure is the browser's to report.
        Ok(mut child) => {
            std::thread::spawn(move || child.wait());
            true
        }
        Err(e) => {
            eprintln!("vk-hub: not opening a browser: running xdg-open: {e}{hint}");
            let _ = std::fs::remove_file(page);
            false
        }
    }
}

/// End every session and void every unspent sign-in link, as a hub starting does.
fn end_access(db: &Db, now: u64) -> Result<()> {
    db.end_ui_logins("vk-hub local", now)?;
    db.end_ui_sessions(None, "vk-hub local", now)?;
    Ok(())
}

async fn remove_later(path: PathBuf, after: Duration) {
    tokio::time::sleep(after).await;
    let _ = std::fs::remove_file(&path);
}

/// The page that moves on to `link`.
fn open_page(link: &str) -> String {
    let mut html = crate::ui::html::Html::new();
    html.raw(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0; url=",
    )
    .text(link)
    .raw("\"><a href=\"")
    .text(link)
    .raw("\">Sign in to vk-hub local</a>");
    html.into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    fn a_name_is_drawn_for_each_start() {
        let name = host_name().unwrap();
        let hex = name
            .strip_prefix("vk-")
            .and_then(|rest| rest.strip_suffix(".localhost"))
            .unwrap();
        assert!(
            hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{name}"
        );
        assert_ne!(host_name().unwrap(), name);
    }

    fn scratch(what: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-hub-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Drawn, bound on both addresses where the host has `::1`, and an asked one refused
    /// rather than moved when either is taken.
    #[tokio::test]
    async fn a_port_is_bound_on_both_addresses_and_a_taken_one_refused() {
        let (port, listeners) = bind_port(None).unwrap();
        let has_v6 = listeners.len() == 2;
        let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        assert_eq!(addrs[0], SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port));
        if has_v6 {
            assert_eq!(addrs[1], SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
        }

        // Taken by the hub itself: refused, naming the port.
        let err = format!("{:#}", bind_port(Some(port)).unwrap_err());
        assert!(err.contains(&format!("port {port} is taken")), "{err}");
        assert!(err.contains("127.0.0.1"), "{err}");
        drop(listeners);
        // Freed, it is bound as asked — unless a test running beside this one drew it meanwhile.
        if let Ok((again, listeners)) = bind_port(Some(port)) {
            assert_eq!(again, port);
            drop(listeners);
        }

        // Taken on ::1 alone, as a squatter would take it: refused too, and drawn around. A
        // port of its own rather than the one just freed, which a child forked meanwhile by a
        // test beside this one may hold until it execs. The kernel-assigned ::1 squatter
        // port may already be in use on 127.0.0.1 by any socket of any process. That refusal
        // names 127.0.0.1 and does not test IPv6 refusal, so draw again.
        if has_v6 {
            let (squatter, port, err) = (0..10)
                .find_map(|_| {
                    let squatter =
                        crate::server::listen(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))
                            .unwrap();
                    let port = squatter.local_addr().unwrap().port();
                    let err = format!("{:#}", bind_port(Some(port)).unwrap_err());
                    (!err.contains("127.0.0.1")).then_some((squatter, port, err))
                })
                .expect("a port taken on ::1 alone");
            assert!(err.contains(&format!("port {port} is taken")), "{err}");
            assert!(err.contains("[::1]"), "{err}");
            let (drawn, listeners) = bind_port(Some(0)).unwrap();
            assert_ne!(drawn, port);
            assert_eq!(listeners.len(), 2);
            drop((squatter, listeners));
        }
    }

    /// A restart ends what the last run opened: a cookie or link caught while the hub was
    /// down opens nothing.
    #[test]
    fn a_restart_ends_every_session_and_link() {
        let db = Db::open_memory().unwrap();
        let ttl = Duration::from_secs(600);
        let (link, _) = db.create_login(Role::Operator, ttl, "uid 7", 1000).unwrap();
        let (secret, session) = db.redeem_login(&link, 1001).unwrap().unwrap();
        let (unspent, _) = db.create_login(Role::Operator, ttl, "uid 7", 1002).unwrap();
        assert!(db.ui_session(&secret, 1003).unwrap().is_some());
        end_access(&db, 1003).unwrap();
        assert!(db.ui_session(&secret, 1003).unwrap().is_none());
        assert!(db.redeem_login(&unspent, 1003).unwrap().is_none());
        let audit = db.audit_page(None, None, 10).unwrap();
        let events: Vec<&str> = audit.iter().map(|(_, row)| row.event.as_str()).collect();
        let ended = format!("vk-hub local ended ui session {} (operator)", session.id);
        assert!(events.contains(&ended.as_str()), "{events:?}");
        assert!(
            events.contains(&"vk-hub local voided 1 unspent sign-in link(s)"),
            "{events:?}"
        );
    }

    /// The page holds the link, escaped, readable by its owner alone, and goes once read.
    #[tokio::test]
    async fn the_browser_s_page_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("open");
        let page = dir.join(OPEN_PAGE);
        let link = "http://vk-0123456789abcdef.localhost:1234/login?t=a&b=\"c";
        vk_fs::write_atomic(&page, open_page(link).as_bytes(), 0o600).unwrap();
        let html = std::fs::read_to_string(&page).unwrap();
        assert!(html.contains("content=\"0; url=http://vk-0123456789abcdef.localhost:1234/login?t=a&amp;b=&quot;c\""), "{html}");
        assert!(!html.contains("b=\"c"), "{html}");
        let mode = std::fs::metadata(&page).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        remove_later(page.clone(), Duration::from_millis(10)).await;
        assert!(!page.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_vk_run_is_an_absolute_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("vk");
        let vk = dir.join("vk");
        std::fs::write(&vk, "#!/bin/sh\n").unwrap();
        assert!(vk_binary(Some(vk.clone())).is_err(), "not executable");
        std::fs::set_permissions(&vk, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(vk_binary(Some(vk.clone())).unwrap(), vk);
        // A path is taken as it is, made absolute; a bare name is looked up on PATH.
        let sh = vk_binary(Some(PathBuf::from("sh"))).unwrap();
        assert!(sh.is_absolute() && sh.ends_with("sh"), "{}", sh.display());
        assert!(vk_binary(Some(PathBuf::from("vk-hub-no-such-binary"))).is_err());
        assert!(vk_binary(Some(PathBuf::from("./vk-hub-no-such-binary"))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Write a `vk` script with `$d` set to its own directory for files shared with the test.
    fn fake_vk(dir: &Path, body: &str) -> PathBuf {
        let vk = dir.join("vk");
        // Write in a child so a concurrent fork cannot inherit a writable descriptor
        // from the test process and cause ETXTBSY on exec.
        vk_fs::write_executable(
            &vk,
            format!("#!/bin/sh\nd=${{0%/*}}\n{body}\n").as_bytes(),
            0o755,
        )
        .unwrap();
        vk
    }

    /// Add a watchdog to [`fake_vk`] for scripts that leave processes running.
    /// [`Local::run`] and [`Local::run_action`] give the script its own group, which the
    /// watchdog kills when the test process exits. [`follow`] shares the test's group.
    fn group_fake_vk(dir: &Path, body: &str) -> PathBuf {
        static LIFELINE: std::sync::OnceLock<(OwnedFd, OwnedFd)> = std::sync::OnceLock::new();
        // Keep the reader for future scripts and the writer until this process exits.
        let (read, _write) = LIFELINE.get_or_init(inherited_pipe);
        fake_vk(
            dir,
            &format!("{}\n{body}", group_watchdog_sh(read.as_raw_fd())),
        )
    }

    /// Only the read end survives exec. Watchdogs see EOF when the last writer closes.
    fn inherited_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: pipe2 writes two descriptors into a local of the right size.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: both descriptors are fresh and owned by nothing else.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // SAFETY: F_SETFD on a descriptor `read` owns.
        assert_eq!(
            unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        (read, write)
    }

    /// Start a background watchdog that kills the script's group at EOF. Use only in a
    /// separate group or `kill 0` will kill the test run. Open the inherited reader via
    /// `/proc` to support descriptors above 9 in `sh`. The open does not need a live writer,
    /// so the watchdog still sees EOF if the test process has already exited.
    ///
    /// The watchdog ignores the initial SIGTERM so it survives until escalation or EOF.
    /// The script restores its own SIGTERM disposition after starting the watchdog.
    fn group_watchdog_sh(read: std::os::fd::RawFd) -> String {
        // Redirect watchdog output so readers see EOF when the script closes its output.
        format!(
            "trap '' TERM\n\
             {{ read _ </proc/self/fd/{read}; kill -s KILL 0; }} >/dev/null 2>&1 &\n\
             trap - TERM"
        )
    }

    /// A process group leader, killed with its group as this is dropped.
    struct Group(std::process::Child);

    impl Drop for Group {
        fn drop(&mut self) {
            let pgid = i32::try_from(self.0.id()).unwrap();
            // SAFETY: a plain syscall on a group this test started.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = self.0.wait();
        }
    }

    /// Run `body` in a new group watched through `read`. Return its stdout line by line.
    fn watched(read: &OwnedFd, body: &str) -> (Group, std::sync::mpsc::Receiver<String>) {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{}\n{body}", group_watchdog_sh(read.as_raw_fd())))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        (Group(child), rx)
    }

    /// Wait up to 30 seconds for the group leader and return its terminating signal, if any.
    fn ended_by(group: &mut Group) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        let pid = group.0.id();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut status = 0;
            // SAFETY: waiting for this test's own child, into a local.
            let waited = unsafe { libc::waitpid(i32::try_from(pid).unwrap(), &mut status, 0) };
            let _ = tx.send((waited, status));
        });
        let (waited, status) = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the group outlived its watchdog's EOF");
        assert_eq!(waited, i32::try_from(pid).unwrap());
        std::process::ExitStatus::from_raw(status).signal()
    }

    #[test]
    fn a_watchdog_ends_its_group_when_the_test_was_gone_before_it_read() {
        let (read, write) = inherited_pipe();
        drop(write);
        let (mut group, _) = watched(&read, "sleep 600 & wait");
        drop(read);
        assert_eq!(ended_by(&mut group), Some(libc::SIGKILL));
    }

    /// Simulate the test process exiting between SIGTERM and escalation to SIGKILL.
    #[test]
    fn a_watchdog_outlives_sigterm_to_end_its_group() {
        let (read, write) = inherited_pipe();
        let (mut group, lines) = watched(
            &read,
            "trap 'echo termed' TERM\necho ready\nwhile :; do sleep 0.1; done",
        );
        drop(read);
        let line = || lines.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(line(), "ready");
        let pgid = i32::try_from(group.0.id()).unwrap();
        // SAFETY: a plain syscall on a group this test started.
        assert_eq!(unsafe { libc::kill(-pgid, libc::SIGTERM) }, 0);
        assert_eq!(line(), "termed");
        drop(write);
        assert_eq!(ended_by(&mut group), Some(libc::SIGKILL));
    }

    /// Completes when `path` exists, letting a slow fake `vk` signal readiness before timeout.
    async fn appears(path: PathBuf) {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Completes once something is written to `path`: a shell's `>>` creates the file before
    /// it writes.
    pub(super) async fn written(path: PathBuf) {
        while !std::fs::metadata(&path).is_ok_and(|m| m.len() > 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn alive(pid: i32) -> bool {
        // A zombie has ended; only its parent, gone, would reap it.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.rsplit(')').next().unwrap_or("").starts_with(" Z"))
    }

    /// The process a fake `vk` left running and named in `pid_file`, killed as this is dropped
    /// should the command under test have failed to, so a failing test leaves nothing behind.
    struct LeftBehind(PathBuf);

    impl LeftBehind {
        fn pid(&self) -> i32 {
            std::fs::read_to_string(&self.0)
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        }

        /// Wait up to 30 seconds for the process to exit.
        async fn ended(&self) -> bool {
            let pid = self.pid();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while alive(pid) {
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        }

        /// Whether it is still running after a moment in which a kill sent to it would land.
        async fn still_running(&self) -> bool {
            let pid = self.pid();
            for _ in 0..50 {
                if !alive(pid) {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        }
    }

    impl Drop for LeftBehind {
        fn drop(&mut self) {
            if let Some(pid) = std::fs::read_to_string(&self.0)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
            {
                // SAFETY: a plain syscall on the test's own child's child.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }

    /// Past its time limit the command is killed with what it started, which held its pipes,
    /// and what it printed so far is kept.
    #[tokio::test]
    async fn a_command_past_its_time_is_killed_with_its_group() {
        let dir = scratch("group");
        let left = LeftBehind(dir.join("pid"));
        let vk = group_fake_vk(
            &dir,
            "sleep 600 & echo $! > \"$d/pid\"\necho started\ntouch \"$d/ready\"\nsleep 600",
        );
        let local = Local::new(vk, dir.join("actions"));
        // Past its time once it has printed, however slowly it starts.
        let out = local
            .run_until(
                &[],
                appears(dir.join("ready")),
                Duration::from_secs(1),
                Keep::Head,
            )
            .await
            .unwrap();
        assert!(!out.ok);
        assert_eq!(out.status, "killed after 1s");
        assert_eq!(out.stdout, "started\n");
        assert!(
            left.ended().await,
            "pid {} outlived its group's kill",
            left.pid()
        );
        drop(left);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An action past its time limit has its group sent SIGTERM first, and what ignored it
    /// killed once the grace runs out. Its output went to a log of its own, private and
    /// removed once it ended.
    #[tokio::test]
    async fn an_action_past_its_time_is_terminated_then_killed() {
        let dir = scratch("term");
        let left = LeftBehind(dir.join("pid"));
        let vk = group_fake_vk(
            &dir,
            // Captured first, then written: dash applies a simple command's redirection to
            // its own descriptors, so `readlink /proc/$$/fd/1 > log` reads `log`.
            "log=$(readlink /proc/$$/fd/1); mode=$(stat -L -c %a /proc/$$/fd/1)\n\
             echo \"$log\" > \"$d/log\"; echo \"$mode\" > \"$d/mode\"\n\
             trap 'echo term >> \"$d/termed\"' TERM\nsleep 600 & echo $! > \"$d/pid\"\n\
             touch \"$d/ready\"\nwhile :; do sleep 0.1; done",
        );
        let local = Local::new(vk, dir.join("actions"));
        // Trigger the timeout after the script writes its reports and installs its trap.
        // An early SIGTERM could interrupt command substitution or kill the shell outright.
        // The grace ends once the trap has run, so the kill comes after the SIGTERM it ignored.
        let ran = local
            .run_action_until(
                &[],
                appears(dir.join("ready")),
                Duration::from_secs(3),
                || written(dir.join("termed")),
            )
            .await
            .unwrap();
        assert!(!ran.ok);
        assert_eq!(ran.status, "terminated after 3s, then killed 1s later");
        assert_eq!(
            std::fs::read_to_string(dir.join("termed")).unwrap(),
            "term\n"
        );
        assert!(left.ended().await, "pid {} outlived its kill", left.pid());
        let log = std::fs::read_to_string(dir.join("log")).unwrap();
        assert!(
            log.starts_with(&format!("{}/", dir.join("actions").display())),
            "{log}"
        );
        assert!(!Path::new(log.trim()).exists(), "{log}");
        assert_eq!(std::fs::read_to_string(dir.join("mode")).unwrap(), "600\n");
        drop(left);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One that ends on SIGTERM is not killed, and says how it ended and what it said last.
    #[tokio::test]
    async fn an_action_that_ends_on_sigterm_says_how() {
        let dir = scratch("termok");
        let vk = group_fake_vk(
            &dir,
            "trap 'echo tearing down; exit 4' TERM\ntouch \"$d/ready\"\nwhile :; do sleep 0.1; done",
        );
        // Trigger the timeout once the trap is set and allow a minute for it to run.
        let ran = Local::new(vk, dir.join("actions"))
            .run_action_until(
                &[],
                appears(dir.join("ready")),
                Duration::from_secs(1),
                || tokio::time::sleep(Duration::from_secs(60)),
            )
            .await
            .unwrap();
        assert_eq!(ran.status, "terminated after 1s, then exit status: 4");
        assert_eq!(ran.last.as_deref(), Some("tearing down"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What an action started in the background is left running once it exits, as a shell
    /// leaves it.
    #[tokio::test]
    async fn an_action_s_background_process_outlives_it() {
        let dir = scratch("leave");
        let left = LeftBehind(dir.join("pid"));
        let vk = group_fake_vk(&dir, "sleep 600 & echo $! > \"$d/pid\"\necho done");
        let ran = Local::new(vk, dir.join("actions"))
            .run_action(&[], Duration::from_secs(30))
            .await
            .unwrap();
        assert!(ran.ok, "{}", ran.status);
        assert_eq!(ran.last.as_deref(), Some("done"));
        assert!(left.still_running().await, "pid {} was killed", left.pid());
        drop(left);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A log grown past its bound is emptied, its end kept for the last line.
    #[test]
    fn an_action_s_log_is_bounded_and_its_end_kept() {
        let dir = scratch("bound");
        let log = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(dir.join("a.log"))
            .unwrap();
        let mut aside = Vec::new();
        use std::io::Write;
        (&log).write_all(&vec![b'x'; 1000]).unwrap();
        bound(&log, &mut aside);
        assert_eq!(log.metadata().unwrap().len(), 1000);
        (&log)
            .write_all(format!("{}\nthe last line\n", "y".repeat(MAX_LOG as usize)).as_bytes())
            .unwrap();
        bound(&log, &mut aside);
        assert_eq!(log.metadata().unwrap().len(), 0);
        assert_eq!(aside.len(), LOG_TAIL);
        assert_eq!(
            last_line(&log, aside.clone()).as_deref(),
            Some("the last line")
        );
        (&log).write_all(b"after\n\n").unwrap();
        assert_eq!(last_line(&log, aside).as_deref(), Some("after"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The logs an earlier hub left are removed as the hub starts, and nothing else.
    #[test]
    fn an_earlier_hub_s_logs_are_cleared() {
        let dir = scratch("clear");
        std::fs::write(dir.join("ab.log"), "x").unwrap();
        std::fs::write(dir.join("keep"), "x").unwrap();
        clear_action_logs(&dir);
        assert!(!dir.join("ab.log").exists() && dir.join("keep").exists());
        clear_action_logs(&dir.join("absent"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An action whose task fails, or is dropped as the runtime goes down, is marked ended,
    /// and the audit log says which.
    #[tokio::test]
    async fn an_action_not_followed_to_its_end_says_why() {
        let dir = scratch("unended");
        let local = Arc::new(Local::new(dir.join("vk"), dir.join("actions")));
        let hub = Arc::new(Hub::new(
            Arc::new(Db::open_memory().unwrap()),
            Some("http://h".into()),
        ));
        let unended = |key: &str| {
            local.lock_actions().insert(
                key.to_string(),
                Action {
                    command: "vk stop -- 1".into(),
                    by: "tester".into(),
                    started_at: 0,
                    ended: None,
                },
            );
            Unended {
                local: local.clone(),
                hub: hub.clone(),
                key: key.to_string(),
                by: "tester".into(),
                what: Some(format!("`vk stop -- 1` on {key}")),
            }
        };
        let failing = unended("a");
        let failed = tokio::spawn(async move {
            let _unended = failing;
            panic!("a bug");
        })
        .await;
        assert!(failed.unwrap_err().is_panic());
        let stopping = unended("b");
        let task = tokio::spawn(async move {
            let _unended = stopping;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        for (key, why) in [("a", "the hub failed"), ("b", "the hub stopped")] {
            let ended = local.action(key).unwrap().ended.unwrap();
            assert!(!ended.ok && ended.said.contains(why), "{ended:?}");
            let events: Vec<String> = hub
                .db
                .audits(None, 10)
                .unwrap()
                .into_iter()
                .map(|r| r.event)
                .collect();
            assert!(
                events.iter().any(|e| e
                    .starts_with(&format!("`vk stop -- 1` on {key} not followed"))
                    && e.contains(why)),
                "{events:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_action_is_shown_as_a_shell_takes_it_and_its_last_line_clipped() {
        let args = ["dev", "up", "--workspace=/src/a b", "it's", "", "-x:y=1"].map(OsString::from);
        assert_eq!(
            shown(&args),
            r"vk dev up '--workspace=/src/a b' 'it'\''s' '' -x:y=1"
        );
        assert_eq!(clip("abc", 3), "abc");
        assert_eq!(clip("abcdé", 4), "abcd…");
        assert_eq!(
            clip(&"é".repeat(300), MAX_SAID).chars().count(),
            MAX_SAID + 1
        );
    }

    /// Its stderr's end is kept, where a failure says why, and its stdout's start, or its end
    /// when asked.
    #[tokio::test]
    async fn stderr_keeps_its_tail_and_stdout_the_end_asked_for() {
        let dir = scratch("tail");
        let vk = fake_vk(
            &dir,
            "echo first; i=0; while [ $i -lt 8000 ]; do \
             echo \"line $i of what came before the failure\"; \
             echo \"line $i of what came before the failure\" >&2; i=$((i+1)); done\n\
             echo last; echo 'the reason it failed' >&2\nexit 3",
        );
        let local = Local::new(vk, dir.join("actions"));
        let out = local
            .run(&[], Duration::from_secs(30), Keep::Head)
            .await
            .unwrap();
        assert!(!out.ok);
        assert_eq!(out.status, "exit status: 3 (output cut at 256 KiB)");
        assert!(out.cut);
        assert!(
            out.stderr.ends_with("the reason it failed\n"),
            "{:?}",
            out.stderr.get(..80)
        );
        assert!(out.stderr.len() <= MAX_STDERR);
        assert!(out.stderr.len() > MAX_STDERR - 64);
        assert!(out.stdout.starts_with("first\n"));
        assert_eq!(out.stdout.len(), MAX_STDOUT);
        let out = local
            .run(&[], Duration::from_secs(30), Keep::Tail)
            .await
            .unwrap();
        assert!(out.cut);
        assert!(
            out.stdout.ends_with("failure\nlast\n"),
            "{:?}",
            out.stdout.get(..80)
        );
        assert_eq!(out.stdout.len(), MAX_STDOUT);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A command that ends while something it left running holds its pipes is waited for at
    /// its end, its output read for a moment longer, and what it left killed.
    #[tokio::test]
    async fn a_command_is_done_when_it_exits_not_when_its_pipes_close() {
        let dir = scratch("drain");
        let left = LeftBehind(dir.join("pid"));
        let vk = group_fake_vk(&dir, "sleep 600 & echo $! > \"$d/pid\"\necho done");
        // Done before its time limit: a run left to it would be killed, not ok.
        let out = Local::new(vk, dir.join("actions"))
            .run(&[], Duration::from_secs(60), Keep::Head)
            .await
            .unwrap();
        assert!(out.ok);
        assert!(
            out.status.contains("its output cut short"),
            "{}",
            out.status
        );
        assert!(!out.cut);
        assert_eq!(out.stdout, "done\n");
        assert!(
            left.ended().await,
            "pid {} outlived its command",
            left.pid()
        );
        drop(left);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn kept_bytes_are_bounded_at_either_end() {
        let mut head = Kept::head(4);
        let mut tail = Kept::tail(4);
        for chunk in [&b"ab"[..], b"cdef", b"", b"ghij"] {
            head.push(chunk);
            tail.push(chunk);
        }
        assert_eq!(head.into_text(), ("abcd".into(), true));
        assert_eq!(tail.into_text(), ("ghij".into(), true));
        let mut short = Kept::tail(4);
        short.push(b"xy");
        assert_eq!(short.into_text(), ("xy".into(), false));
        let mut exact = Kept::head(4);
        exact.push(b"wxyz");
        assert_eq!(exact.into_text(), ("wxyz".into(), false));
    }

    /// A cut through a character drops what is left of it, and bytes that are no UTF-8 still
    /// decode to no more than the cap.
    #[test]
    fn kept_text_is_cut_at_a_character() {
        // "é" is two bytes, "€" three: a cap of 4 cuts either.
        let mut head = Kept::head(4);
        head.push("aé€".as_bytes());
        assert_eq!(head.into_text(), ("aé".into(), true));
        let mut tail = Kept::tail(4);
        tail.push("€aé".as_bytes());
        assert_eq!(tail.into_text(), ("aé".into(), true));
        let mut tail = Kept::tail(4);
        tail.push("x€é".as_bytes());
        assert_eq!(tail.into_text(), ("é".into(), true));
        let mut bad = Kept::tail(4);
        bad.push(&[0xff; 4]);
        let (text, cut) = bad.into_text();
        assert_eq!((text.as_str(), cut), ("\u{fffd}", true));
        let mut whole = Kept::head(8);
        whole.push("é€".as_bytes());
        assert_eq!(whole.into_text(), ("é€".into(), false));
    }

    #[test]
    fn a_list_of_another_version_is_refused() {
        let list = parse(br#"{"version":1,"workloads":[]}"#).unwrap();
        assert!(list.workloads.is_empty());
        let err = parse(br#"{"version":2,"workloads":"changed"}"#).unwrap_err();
        assert!(format!("{err:#}").contains("version 2"), "{err:#}");
        assert!(parse(b"virtkit: oops").is_err());
    }

    /// Valid state directory names such as `123` and `App` can still be invalid VM names.
    #[test]
    fn a_listed_name_is_kept_only_when_it_is_one() {
        let line = |name: &str| {
            format!(
                r#"{{"version":1,"workloads":[{{"id":"0011223344556677","kind":"dev",
                "state_dir":"/s","label":null,"project":null,"job_name":null,"job_id":null,
                "workspace":null,"environment":null,"pid":null,"cpus":null,
                "mem_reserved_mib":null,"started_at":null,"name":"{name}"}}]}}"#
            )
        };
        let name = |n: &str| parse(line(n).as_bytes()).unwrap().workloads[0].name.clone();
        assert_eq!(name("staging").as_deref(), Some("staging"));
        for bad in ["123", "App"] {
            assert_eq!(name(bad), None, "{bad}");
        }
    }

    /// A child that prints two lists and ends: both are taken, and its end is a failure the
    /// hub reports and starts it again over.
    #[tokio::test]
    async fn the_child_s_lists_are_followed_until_it_ends() {
        let dir = std::env::temp_dir().join(format!("vk-hub-follow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vk = fake_vk(
            &dir,
            "[ \"$1 $2\" = 'workloads --watch' ] || exit 9\n\
             echo '{\"version\":1,\"workloads\":[],\"omitted\":3}'\n\
             echo '{\"version\":1,\"workloads\":[],\"omitted\":4}'",
        );
        let hub = Hub::new(
            Arc::new(Db::open_memory().unwrap()),
            Some("http://hub.example".into()),
        );
        let local = Local::new(vk, dir.join("actions"));
        let changes = hub.subscribe();
        let err = follow(&local, &hub).await.unwrap_err();
        assert!(format!("{err:#}").contains("exited"), "{err:#}");
        assert!(changes.has_changed().unwrap());
        match local.listing() {
            Listing::Listed(list) => assert_eq!(list.omitted, 4),
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
