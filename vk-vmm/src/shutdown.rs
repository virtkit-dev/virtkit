//! Graceful guest shutdown. Killing a VMM cuts power, losing cached writes and leaving every
//! filesystem dirty. For a writable `disk` or `overlay,persist` volume, `--disk` image or
//! persistent root, request `vk-agent poweroff` and allow up to [`STOP_GRACE`] before killing
//! the VMM. On Ctrl-C during primary boot, press the power button first if the agent has yet
//! to answer. See the agent's `poweroff` module for init-specific behavior.
//!
//! A guest whose agent cannot be reached still gets an orderly stop: [`press_power_button`]
//! SIGTERMs the VMM, whose libkrun boot child turns that into an ACPI power-button press.
//! [`request_reboot`] and [`hard_reset`] are the reboot equivalents — the agent over vsock, or
//! SIGUSR1 to the boot child's keeper, which relaunches the VM in place (see `libkrun_sys::keep`).

use std::os::fd::RawFd;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use vk_core::addr::SocketAddr;
use vk_core::status::{BOOT_PROBE_BUDGET, get_status_within};

use crate::libkrun_sys::QUIT_BACKSTOP;

/// Maximum guest shutdown time, including the poweroff request. A systemd guest stops its units
/// within this (its per-unit default is 90 s, though a service unit rarely approaches it).
/// `vk-agent init` gives the guest's other processes 10 s (`TERM_GRACE` in
/// `vk-agent/src/poweroff.rs`), then its service 20 s (`SERVICE_STOP_GRACE_SECS` in
/// `vk-agent/src/init.rs`), then powers off regardless.
pub const STOP_GRACE: Duration = Duration::from_secs(60);

/// Maximum time for the poweroff request to reach the guest. The request returns when shutdown
/// begins, so exceeding this budget means the guest cannot answer.
const REQUEST_BUDGET: Duration = Duration::from_secs(10);

/// Request poweroff from every live guest, each watched on a thread of its own so one guest's
/// probes and requests never delay another's. Accepted requests share one [`STOP_GRACE`]
/// deadline, and a guest that turns out to have rebooted instead is asked again. A refused
/// request is retried if the guest answers within [`REFUSED_WAIT`] — a guest caught between
/// two boots has no agent to ask — and the VMM is killed otherwise. Kill and reap every
/// remaining VMM. Return the name of each guest that lost power and the reason.
pub fn power_off_then_kill(vmms: &mut [(&str, &SocketAddr, &mut Child)]) -> Vec<(String, String)> {
    power_off_then_kill_within(vmms, REFUSED_WAIT)
}

/// How long a guest that refused its poweroff has to answer before its VMM is killed. A reset
/// between two boots is refused, and the next boot's agent answers within a few seconds. It is
/// also what a guest that cannot be reached, or keeps refusing, costs the stop before the kill.
const REFUSED_WAIT: Duration = Duration::from_secs(10);

fn power_off_then_kill_within(
    vmms: &mut [(&str, &SocketAddr, &mut Child)],
    refused_wait: Duration,
) -> Vec<(String, String)> {
    let deadline = Instant::now() + STOP_GRACE;
    // A watcher that cannot be spawned drops its closure, so the child is reached through a
    // lock rather than moved in: the kill that replaces the watcher needs it back.
    let guests: Vec<_> = vmms
        .iter_mut()
        .map(|(name, addr, child)| {
            let label = format!("service {name}");
            (*name, label, *addr, Mutex::new(&mut **child))
        })
        .collect();
    std::thread::scope(|s| {
        let watchers: Vec<_> = guests
            .iter()
            .map(|(name, label, addr, child)| {
                let watcher = std::thread::Builder::new().spawn_scoped(s, move || {
                    watch_stop(label, addr, &mut lock(child), None, deadline, refused_wait)
                });
                // Without a watcher, kill it now rather than after the others are joined.
                let watcher = watcher.map_err(|e| {
                    let why = format!("no thread to stop it ({e})");
                    kill_for(label, &mut lock(child), why)
                });
                (*name, label, child, watcher)
            })
            .collect();
        watchers
            .into_iter()
            .filter_map(|(name, label, child, watcher)| {
                let killed = match watcher {
                    Ok(watcher) => watcher.join().unwrap_or_else(|_| {
                        let why = "its stop watcher panicked".to_string();
                        Some(kill_for(label, &mut lock(child), why))
                    }),
                    Err(why) => Some(why),
                };
                killed.map(|why| (name.to_string(), why))
            })
            .collect()
    })
}

/// Lock a guest's VMM. A poisoned lock only means its watcher panicked; the
/// child is still there to kill.
fn lock<'a, 'c>(child: &'a Mutex<&'c mut Child>) -> MutexGuard<'a, &'c mut Child> {
    child.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Log `why`, kill and reap `guest`, and return the reason.
fn kill_for(guest: &str, child: &mut Child, why: String) -> String {
    eprintln!("virtkit: {guest}: {why} — killing the VM");
    kill_and_reap(child);
    why
}

/// Primary guest state when [`power_off_run_vm`] starts.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RunVm {
    /// Ctrl-C arrived before the agent answered. Allow [`BOOTING_WAIT`] in case the guest
    /// is still booting. It may have hung or crashed.
    Booting,
    /// The agent answered or still has the full grace to answer.
    Up,
    /// The agent answered earlier but refused poweroff or could no longer be reached.
    Refused,
}

/// Shorter [`REFUSED_WAIT`] for a guest interrupted during boot. It has little to save,
/// so allow only enough time for a nearly complete boot to finish.
const BOOTING_WAIT: Duration = Duration::from_secs(3);

/// Shut down the primary as [`power_off_then_kill`] does services. If the agent cannot
/// accept the request, press the ACPI power button so a guest that lost only its agent can
/// still shut down within [`STOP_GRACE`]. Call outside any runtime. This blocks on its own.
pub fn power_off_run_vm(addr: &SocketAddr, child: &mut Child, was: RunVm) {
    power_off_run_vm_within(addr, child, was, BOOTING_WAIT);
}

fn power_off_run_vm_within(
    addr: &SocketAddr,
    child: &mut Child,
    was: RunVm,
    booting_wait: Duration,
) {
    // A reaped child's PID may already belong to another process.
    if child.try_wait().ok().flatten().is_some() {
        return;
    }
    let asked = match was {
        RunVm::Booting => Err(anyhow::anyhow!("it has not answered yet")),
        RunVm::Refused => Ok(false),
        RunVm::Up => own_runtime()
            .map_err(Into::into)
            .and_then(|rt| rt.block_on(ask_unless_ended(addr, REQUEST_BUDGET))),
    };
    if !matches!(asked, Ok(true)) {
        press_power_button(child);
    }
    let wait = match was {
        RunVm::Booting => booting_wait,
        // The guest may be shutting down despite a lost reply or in response to the button.
        RunVm::Up | RunVm::Refused => STOP_GRACE,
    };
    let deadline = Instant::now() + STOP_GRACE;
    watch_stop("run VM", addr, child, Some(asked), deadline, wait);
}

/// Ask the guest at `addr` to power off. Treat interruption by [`end_now`] as refusal.
async fn ask_unless_ended(addr: &SocketAddr, budget: Duration) -> Result<bool> {
    tokio::select! {
        asked = agent_command(addr, "poweroff", budget) => asked,
        () = ended_now() => Ok(false),
    }
}

/// Use the initial result `asked` or ask `guest` at `addr` to power off. Retry after each
/// reset until the VMM exits or its [`Watch`] expires. Return the reason for any forced stop.
fn watch_stop(
    guest: &str,
    addr: &SocketAddr,
    child: &mut Child,
    asked: Option<Result<bool>>,
    deadline: Instant,
    refused_wait: Duration,
) -> Option<String> {
    // An unreadable status counts as alive; the kill below settles it.
    if child.try_wait().ok().flatten().is_some() {
        // Exited on its own before it could be asked.
        kill_and_reap(child);
        return None;
    }
    // This thread is the guest's own, so it blocks on a runtime of its own.
    let rt = match own_runtime() {
        Ok(rt) => rt,
        Err(e) => {
            let why = format!("no runtime to stop it ({e})");
            return Some(kill_for(guest, child, why));
        }
    };
    let ask = |budget| rt.block_on(ask_unless_ended(addr, budget));
    let asked = asked.unwrap_or_else(|| ask(REQUEST_BUDGET));
    let mut watch = Watch::new(asked, Instant::now(), deadline, refused_wait);
    let mut next_probe = Instant::now();
    loop {
        if ending_now() {
            return Some(kill_for(guest, child, "asked again to stop".into()));
        }
        let now = Instant::now();
        let answers = (now >= next_probe).then(|| {
            next_probe = now + REBOOT_PROBE_EVERY;
            let budget = BOOT_PROBE_BUDGET.min(watch.until.saturating_duration_since(now));
            rt.block_on(get_status_within(addr, budget)).is_ok()
        });
        // An unreadable status is taken as alive: keep waiting, the deadline bounds it.
        let exited = child.try_wait().ok().flatten().is_some();
        let now = Instant::now();
        match watch.step(now, exited, answers) {
            Action::Keep => std::thread::sleep(Duration::from_millis(50)),
            Action::Ask => watch.asked(ask(
                REQUEST_BUDGET.min(watch.until.saturating_duration_since(now))
            )),
            Action::Kill(why) => return Some(kill_for(guest, child, why)),
            Action::Reaped => {
                kill_and_reap(child);
                return None;
            }
        }
    }
}

/// Track a stopping guest's agent history, wait limit, and refusal reason to report if
/// it never answers.
struct Watch {
    reboots: Reboots,
    until: Instant,
    /// Shared [`STOP_GRACE`] deadline for an accepted request.
    deadline: Instant,
    refused: Option<String>,
    /// Last failed retry after a reset, following an accepted request.
    last_ask: Option<String>,
}

/// What a guest's watcher does next.
#[derive(Debug, PartialEq)]
enum Action {
    Keep,
    /// The guest is back from a reset: ask this boot to power off.
    Ask,
    Kill(String),
    /// The VMM exited: reap it.
    Reaped,
}

impl Watch {
    /// Watch a guest whose first poweroff request had `outcome`.
    fn new(outcome: Result<bool>, now: Instant, deadline: Instant, refused_wait: Duration) -> Self {
        match refusal(outcome) {
            None => Self {
                reboots: Reboots::default(),
                until: deadline,
                deadline,
                refused: None,
                last_ask: None,
            },
            why => Self {
                // Silent so far: its first answer is a boot to ask.
                reboots: Reboots::silent(),
                until: (now + refused_wait).min(deadline),
                deadline,
                refused: why,
                last_ask: None,
            },
        }
    }

    /// Choose the next action at `now` from the VMM's `exited` state and optional agent
    /// probe result, `answers`.
    fn step(&mut self, now: Instant, exited: bool, answers: Option<bool>) -> Action {
        if exited {
            return Action::Reaped;
        }
        if now >= self.until {
            let grace = STOP_GRACE.as_secs();
            return Action::Kill(match (self.refused.take(), self.last_ask.take()) {
                (Some(why), _) => why,
                (None, Some(why)) => {
                    format!("did not power off within {grace} s (last re-ask: {why})")
                }
                (None, None) => format!("did not power off within {grace} s"),
            });
        }
        if let Some(answers) = answers
            && self.reboots.observe(answers)
        {
            return Action::Ask;
        }
        Action::Keep
    }

    /// Record a poweroff retry's `outcome` after a reset. Only acceptance changes the wait
    /// limit: failure likely caught another reset, so retry when the next boot answers.
    /// After an accepted request, a failed retry only adds context to the timeout report.
    fn asked(&mut self, outcome: Result<bool>) {
        match refusal(outcome) {
            None => {
                self.refused = None;
                self.last_ask = None;
                self.until = self.deadline;
            }
            why if self.refused.is_some() => self.refused = why,
            why => self.last_ask = why,
        }
    }
}

/// Return the poweroff refusal reason, or `None` if the guest accepted the request.
fn refusal(outcome: Result<bool>) -> Option<String> {
    match outcome {
        Ok(true) => None,
        Ok(false) => Some("poweroff refused".to_string()),
        Err(e) => Some(format!("could not ask its agent ({e:#})")),
    }
}

/// How often a stop checks whether a guest that accepted its poweroff has rebooted instead.
/// A guest reset leaves the agent silent from the old boot's end to the new boot's agent
/// start, about a second for `vk-agent init`; probing faster than that sees the gap.
const REBOOT_PROBE_EVERY: Duration = Duration::from_millis(250);

/// A guest's agent across a stop: a poweroff it accepted while already rebooting resets the
/// guest, and the VMM keeper relaunches it rather than exiting. The agent then goes silent
/// and answers again, from a boot nobody asked to power off. One missed probe is enough: a
/// slow answer taken for a reset only asks a guest already powering off again, which is
/// harmless.
#[derive(Default)]
struct Reboots {
    silent: bool,
}

impl Reboots {
    /// An agent already taken for silent, as one that could not be asked.
    fn silent() -> Self {
        Self { silent: true }
    }

    /// Record one probe; true when the agent answers after having gone silent — a new boot.
    fn observe(&mut self, answers: bool) -> bool {
        let rebooted = self.silent && answers;
        self.silent = !answers;
        rebooted
    }
}

/// Create a current-thread runtime for a dedicated shutdown thread.
fn own_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Run `task` on a dedicated thread with its own runtime: a synchronous caller may be on the
/// owner's runtime, which must not block on its own futures. Thread creation failure is
/// returned for the caller to treat as a refusal; panicking would poison the held units lock.
pub fn on_own_runtime<T, F, Fut>(task: F) -> std::io::Result<JoinHandle<Result<T>>>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<T>>,
{
    std::thread::Builder::new().spawn(move || own_runtime()?.block_on(task()))
}

/// Run `vk-agent <command>` over the guest's exec channel within `budget`.
/// Return whether it exited with status 0.
async fn agent_command(addr: &SocketAddr, command: &str, budget: Duration) -> Result<bool> {
    Ok(agent_status(addr, command, budget).await? == Some(0))
}

/// [`agent_command`], returning the exit status, or `None` if a signal ended the command.
async fn agent_status(addr: &SocketAddr, command: &str, budget: Duration) -> Result<Option<i32>> {
    let result = tokio::time::timeout(
        budget,
        crate::guestexec::exec_script(
            addr,
            &[
                crate::guestexec::GUEST_AGENT.to_string(),
                command.to_string(),
            ],
            Vec::new(),
            // Only root may identify and signal the guest's PID 1, and the session's default
            // user is the image's USER.
            Some(crate::guestexec::GUEST_ROOT.into()),
            &crate::guestexec::OutputSink::Inherit,
            None,
        ),
    )
    .await??;
    Ok(result.code)
}

/// Allow the keeper time to exit after it kills a stuck boot child at [`QUIT_BACKSTOP`].
pub const END_GRACE: Duration = QUIT_BACKSTOP.saturating_add(Duration::from_secs(2));

/// Stop and reap `child` without guest cooperation. SIGUSR2 asks the VM to flush its disks
/// and exit with its keeper (`libkrun_sys::keep`). Fall back to SIGKILL after [`END_GRACE`]
/// or immediately if the pid won't fit in an `i32`. Killing only the keeper can leave a guest
/// that ignores the power button running for over a minute on its replacement's disks.
pub fn kill_and_reap(child: &mut Child) {
    end_and_reap(child, libc::SIGUSR2);
}

/// Like [`kill_and_reap`] for a VM with only disposable writable disks. SIGPWR skips the flush.
pub fn cut_power(child: &mut Child) {
    end_and_reap(child, libc::SIGPWR);
}

/// Signal all `children` before waiting for any. SIGPWR also terminates non-VMM helpers.
pub fn cut_power_all(children: &mut [Child]) {
    for child in children.iter_mut() {
        // Once reaped, its pid may be another process's.
        if child.try_wait().ok().flatten().is_none() {
            signal_child(child, libc::SIGPWR);
        }
    }
    children.iter_mut().for_each(cut_power);
}

/// Before exit or leaving start threads behind, end child VMs as [`kill_and_reap`] does.
/// A guest that ignores the power button can outlive the run after parent death. Spare
/// unrelated children such as detached gc and jobs inherited from the shell that execed
/// this process. VM owners still reap their children.
pub fn end_child_vms() {
    let deadline = Instant::now() + END_GRACE;
    let mut asked = std::collections::HashSet::new();
    loop {
        let mut left = children();
        left.retain(|&pid| crate::vmm::is_vmm(pid));
        if left.is_empty() {
            return;
        }
        let late = Instant::now() >= deadline;
        for &pid in &left {
            // SAFETY: kill(2) on a child; an owner reaping it meanwhile leaves its pid free for
            // microseconds, too short for the kernel to hand it out again.
            if late {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            } else if asked.insert(pid) {
                unsafe { libc::kill(pid, libc::SIGUSR2) };
            }
        }
        if late {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The pids of this process's children that have not exited.
fn children() -> Vec<libc::pid_t> {
    let me = std::process::id().to_string();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    procs
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(|pid: &libc::pid_t| {
            // `pid (comm) state ppid …`, and a comm may hold spaces and parentheses.
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                let mut rest = stat
                    .rsplit_once(')')
                    .map_or("", |(_, r)| r)
                    .split_ascii_whitespace();
                rest.next().is_some_and(|state| !matches!(state, "Z" | "X"))
                    && rest.next() == Some(&me)
            })
        })
        .collect()
}

fn end_and_reap(child: &mut Child, sig: libc::c_int) {
    // An unreadable status counts as alive. Once reaped, its pid may be another process's.
    if child.try_wait().ok().flatten().is_none() && signal_child(child, sig) {
        wait_exit(child, Instant::now() + END_GRACE);
    }
    // A child that already exited makes kill fail; wait then just returns its status.
    let _ = child.kill();
    let _ = child.wait();
}

/// Ask the `vk run` guest at `addr` to power off. Return whether it accepted and log
/// any error sending the request.
pub async fn ask_poweroff(addr: &SocketAddr) -> bool {
    match agent_command(addr, "poweroff", REQUEST_BUDGET).await {
        Ok(accepted) => accepted,
        Err(e) => {
            eprintln!("virtkit: run VM: poweroff request failed ({e:#})");
            false
        }
    }
}

/// Resolve once this run's stdout or stderr is a pipe or socket whose reader has gone (`vk run
/// … | head`, a `while read` loop that ended) or a terminal that hung up; the closed one(s) by
/// then point at /dev/null. A print to them would panic its thread on `EPIPE`, which wedged a
/// compose run with its guests still running (the thread the run then waited on was gone, and
/// its own teardown printed too). A run that waits on this hears it as it hears `vk stop`, and
/// powers its guests off. Never resolves for files and live terminals, for a socket whose peer
/// only half-closed it, in the `--detach` child (whose output goes to its log), or if the watch
/// cannot start. Once the output has closed, it resolves at once on every later call.
pub async fn output_closed() {
    use std::sync::OnceLock;
    static CLOSED: OnceLock<Option<tokio::sync::watch::Receiver<bool>>> = OnceLock::new();

    if crate::detach::is_child() {
        return std::future::pending().await;
    }
    let watch = CLOSED.get_or_init(|| {
        let (tx, rx) = tokio::sync::watch::channel(false);
        // A thread of its own rather than the blocking pool: it may wait in `poll` for the
        // whole run, and a runtime waits for its blocking tasks before it shuts down.
        std::thread::Builder::new()
            .name("vk-output-watch".into())
            .spawn(move || {
                let closed = wait_closed([libc::STDOUT_FILENO, libc::STDERR_FILENO]);
                if !closed.is_empty() {
                    // Here, at once: any thread may print before a waiter is polled.
                    discard(&closed);
                    let _ = tx.send(true);
                }
            })
            .ok()
            .map(|_| rx)
    });
    let Some(mut rx) = watch.clone() else {
        return std::future::pending().await;
    };
    if rx.wait_for(|closed| *closed).await.is_err() {
        std::future::pending().await
    }
}

/// [`output_closed`] when `watch`, else never: a run's second wait for a stop (a further
/// signal ends it at once) must not take the output that already stopped it for another.
pub async fn output_closed_if(watch: bool) {
    if watch {
        output_closed().await
    } else {
        std::future::pending().await
    }
}

/// Point the descriptors `fds` at /dev/null.
fn discard(fds: &[RawFd]) {
    if let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") {
        use std::os::fd::AsRawFd;
        for &fd in fds {
            // SAFETY: dup2 onto a descriptor this process owns.
            unsafe { libc::dup2(null.as_raw_fd(), fd) };
        }
    }
}

/// Block until one of the written-to descriptors `fds` reports an error or a hang-up; those
/// that did. Empty if `poll` fails for good, or once every one of them is closed (std opens
/// /dev/null over closed standard descriptors at startup, so only after a later close).
fn wait_closed(fds: [RawFd; 2]) -> Vec<RawFd> {
    let mut polled = fds.map(|fd| libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    });
    loop {
        // SAFETY: `polled` is a valid array of `polled.len()` pollfd structures.
        let ready = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, -1) };
        if ready < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Vec::new();
        }
        let closed: Vec<RawFd> = polled
            .iter()
            .filter(|p| p.revents & (libc::POLLERR | libc::POLLHUP) != 0)
            .map(|p| p.fd)
            .collect();
        if !closed.is_empty() {
            return closed;
        }
        // POLLNVAL: a closed descriptor, polled no more (else poll would return at once).
        for p in &mut polled {
            if p.revents & libc::POLLNVAL != 0 {
                p.fd = -1;
            }
        }
        if polled.iter().all(|p| p.fd < 0) {
            return Vec::new();
        }
    }
}

/// Wait for SIGTERM, as sent by `vk stop` and `vk publish stop`.
/// If the handler cannot be installed, wait forever and leave SIGTERM's default termination
/// in place.
pub fn terminate_signal() -> impl Future<Output = ()> {
    let signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
    async {
        match signal {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    }
}

/// Ask the guest at `addr` to reboot (`vk-agent reboot` over the exec channel) and report
/// whether it accepted. The guest resets in place; the boot child's keeper relaunches it. A
/// refusal means the caller falls back to a hard reset. Runs on [`on_own_runtime`].
pub fn request_reboot(addr: &SocketAddr) -> bool {
    let addr = addr.clone();
    let request =
        on_own_runtime(move || async move { agent_command(&addr, "reboot", REQUEST_BUDGET).await });
    matches!(request.map(JoinHandle::join), Ok(Ok(Ok(true))))
}

/// Ask the guest at `addr` whether it is about to reboot or already shutting down for a reboot.
/// `systemctl reboot` returns while the guest still runs, so the agent's status does not show the
/// reboot yet. Fails without an answer: a guest that shuts down can end the command that asks, or
/// be unable to start it.
pub async fn reboot_pending(addr: &SocketAddr) -> Result<bool> {
    // Longer than the agent itself waits for systemd and logind.
    const BUDGET: Duration = Duration::from_secs(150);
    match agent_status(addr, "reboot-pending", BUDGET).await? {
        Some(status) => Ok(status == 0),
        None => bail!("a signal ended `vk-agent reboot-pending`"),
    }
}

/// SIGTERM the VMM `child`: its libkrun boot child presses the guest's ACPI power button (an
/// orderly power-off) rather than dying. The stop fallback when the agent is
/// unreachable. Returns false only if the pid is unusable.
pub fn press_power_button(child: &Child) -> bool {
    signal_child(child, libc::SIGTERM)
}

/// SIGUSR1 the VMM `child`: its keeper hard-resets the guest (ends the VM through its quit,
/// killing it only if it lingers) and relaunches it in place — the reboot equivalent of the
/// power button, for an unreachable agent.
pub fn hard_reset(child: &Child) -> bool {
    signal_child(child, libc::SIGUSR1)
}

fn signal_child(child: &Child, sig: libc::c_int) -> bool {
    match i32::try_from(child.id()) {
        // SAFETY: kill(2); the worst case is ESRCH if the child already exited.
        Ok(pid) => {
            unsafe { libc::kill(pid, sig) };
            true
        }
        Err(_) => false,
    }
}

/// Set by [`end_now`].
static ENDING_NOW: AtomicBool = AtomicBool::new(false);

/// On a second stop request, cancel current and future poweroff waits so callers can
/// end the VMs.
pub fn end_now() {
    ENDING_NOW.store(true, Ordering::SeqCst);
}

/// Whether [`end_now`] was called.
pub fn ending_now() -> bool {
    ENDING_NOW.load(Ordering::SeqCst)
}

/// Resolve once [`end_now`] was called.
pub async fn ended_now() {
    while !ending_now() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `deadline`, or [`end_now`], for the guest of the VMM `child` to power off.
pub fn wait_power_off(child: &mut Child, deadline: Instant) {
    wait_exit_while(child, || !ending_now() && Instant::now() < deadline);
}

/// Wait until `deadline` for the VMM `child` to exit.
pub fn wait_exit(child: &mut Child, deadline: Instant) {
    wait_exit_while(child, || Instant::now() < deadline);
}

fn wait_exit_while(child: &mut Child, waiting: impl Fn() -> bool) {
    // Short at first: a VM ended rather than powered off is gone in milliseconds.
    let mut step = Duration::from_millis(1);
    while waiting() {
        // An unreadable status is taken as alive: keep waiting, `waiting` bounds it.
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        std::thread::sleep(step);
        step = (step * 2).min(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pipe: (read end, write end).
    fn pipe() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: a valid two-int array; the descriptors are owned from here on.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: both were just opened, and are owned by nothing else.
        unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    /// `wait_closed` on a thread, its result to come. A test takes it before it drops the
    /// descriptors: their numbers would go to another test's files meanwhile.
    fn waiting(fds: [RawFd; 2]) -> std::sync::mpsc::Receiver<Vec<RawFd>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(wait_closed(fds));
        });
        rx
    }

    #[test]
    fn a_pipe_whose_reader_has_gone_is_closed_output_and_the_other_is_kept() {
        use std::os::fd::AsRawFd;
        let (reader, writer) = pipe();
        let (_live_reader, live) = pipe();
        drop(reader);
        let closed = waiting([live.as_raw_fd(), writer.as_raw_fd()]);
        assert_eq!(
            closed.recv_timeout(Duration::from_secs(60)),
            Ok(vec![writer.as_raw_fd()])
        );
    }

    #[test]
    fn a_live_pipe_and_a_file_are_not_closed_output() {
        use std::os::fd::AsRawFd;
        let (reader, writer) = pipe();
        let file = std::fs::File::open("/dev/null").unwrap();
        let fds = [writer.as_raw_fd(), file.as_raw_fd()];
        let closed = waiting(fds);
        assert!(closed.recv_timeout(Duration::from_millis(200)).is_err());
        // The reader gone, the wait ends, before the descriptors go.
        drop(reader);
        assert_eq!(
            closed.recv_timeout(Duration::from_secs(60)),
            Ok(vec![writer.as_raw_fd()])
        );
    }

    /// The port a guest's exec channel would be on; nothing listens on it here.
    const EXEC_PORT: u32 = 4444;

    fn spawn(cmd: &str, args: &[&str]) -> crate::testchild::Kept {
        crate::testchild::Kept::spawn(std::process::Command::new(cmd).args(args))
    }

    #[test]
    fn wait_exit_returns_once_the_child_is_gone() {
        let mut child = spawn("true", &[]);
        let deadline = Instant::now() + Duration::from_secs(600);
        wait_exit(&mut child, deadline);
        // Returned on the exit, not on running out the deadline.
        assert!(Instant::now() < deadline);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn wait_exit_gives_up_at_the_deadline() {
        // Outlives the test, so it is still running when the wait gives up.
        let mut child = spawn("sleep", &["3600"]);
        let started = Instant::now();
        wait_exit(&mut child, started + Duration::from_millis(200));
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(child.try_wait().unwrap().is_none());
        kill_and_reap(&mut child);
    }

    /// The mock keeper stops its VM on either signal. Both must exit for stdout to reach EOF.
    #[test]
    fn a_forced_end_takes_the_vm_with_its_keeper() {
        use std::io::{BufRead, Read};
        for (sig, end) in [
            ("USR2", kill_and_reap as fn(&mut Child)),
            ("PWR", cut_power),
        ] {
            let script = format!("trap 'kill $!; wait $!; exit 0' {sig}; sleep 3600 & echo; wait");
            let mut keeper = crate::testchild::Kept::spawn(
                std::process::Command::new("sh")
                    .args(["-c", &script])
                    .stdout(std::process::Stdio::piped()),
            );
            let mut out = std::io::BufReader::new(keeper.stdout.take().unwrap());
            out.read_line(&mut String::new()).unwrap();
            end(&mut keeper);
            assert!(keeper.try_wait().unwrap().is_some());
            assert_eq!(out.read_to_end(&mut Vec::new()).unwrap(), 0);
        }
    }

    #[test]
    fn a_power_cut_ends_helpers_that_are_no_vm_too() {
        let mut children: Vec<Child> = (0..2)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("3600")
                    .spawn()
                    .unwrap()
            })
            .collect();
        cut_power_all(&mut children);
        for child in &mut children {
            use std::os::unix::process::ExitStatusExt;
            let status = child.try_wait().unwrap().unwrap();
            assert_eq!(status.signal(), Some(libc::SIGPWR));
        }
    }

    /// A guest whose agent cannot be asked acts on its power button.
    #[test]
    fn a_run_vm_without_an_agent_has_its_power_button_pressed() {
        use std::io::BufRead;
        use std::os::unix::process::ExitStatusExt;
        let dir = vk_testtmp::Scratch::dir("power-button");
        let addr = crate::vmm::exec_addr(&dir.join("vsock.sock"), EXEC_PORT);
        for was in [RunVm::Booting, RunVm::Up, RunVm::Refused] {
            let mut vmm = crate::testchild::Kept::spawn(
                std::process::Command::new("sh")
                    .args([
                        "-c",
                        "trap 'exit 7' TERM; echo; while :; do sleep 0.1; done",
                    ])
                    .stdout(std::process::Stdio::piped()),
            );
            let mut out = std::io::BufReader::new(vmm.stdout.take().unwrap());
            out.read_line(&mut String::new()).unwrap();
            power_off_run_vm_within(&addr, &mut vmm, was, STOP_GRACE);
            let status = vmm.try_wait().unwrap().unwrap();
            assert_eq!((status.code(), status.signal()), (Some(7), None), "{was:?}");
        }
    }

    #[test]
    fn power_off_then_kill_reports_a_guest_that_could_not_be_asked() {
        // With no VMM socket, poweroff is refused immediately. Kill the guest after its
        // wait for an answer expires.
        let dir = std::env::temp_dir().join(format!("vk-shutdown-test-{}", std::process::id()));
        let addr = crate::vmm::exec_addr(&dir.join("vsock.sock"), EXEC_PORT);
        let mut child = spawn("sleep", &["3600"]);
        let started = Instant::now();
        let wait = Duration::from_millis(500);
        let killed = power_off_then_kill_within(&mut [("db", &addr, &mut child)], wait);
        let [(name, why)] = &killed[..] else {
            panic!("{killed:?}");
        };
        assert_eq!(name, "db");
        assert!(why.starts_with("could not ask its agent"), "{why}");
        assert!(started.elapsed() >= wait);
        // A refusal should trigger the kill before the shared deadline for accepted requests.
        assert!(started.elapsed() < STOP_GRACE);
        assert!(child.try_wait().unwrap().is_some());
    }

    /// Run separately because the test ends every child VM in this process.
    #[test]
    fn an_exiting_process_ends_its_vms_and_no_other_child() {
        if crate::testchild::rerun_alone(
            "shutdown::tests::an_exiting_process_ends_its_vms_and_no_other_child",
        ) {
            return;
        }
        let mut vms: Vec<_> = (0..2)
            .map(|_| {
                crate::testchild::Kept::spawn(
                    std::process::Command::new("sleep")
                        .arg("3600")
                        .env(crate::vmm::BOOT_SPEC_ENV, "{}"),
                )
            })
            .collect();
        let mut other = spawn("sleep", &["3600"]);
        end_child_vms();
        for vm in &mut vms {
            assert!(vm.try_wait().unwrap().is_some());
        }
        assert!(other.try_wait().unwrap().is_none());
        kill_and_reap(&mut other);
    }

    /// In a process of its own: nothing takes [`end_now`] back.
    #[test]
    fn a_second_stop_request_ends_every_wait_for_a_power_off() {
        if crate::testchild::rerun_alone(
            "shutdown::tests::a_second_stop_request_ends_every_wait_for_a_power_off",
        ) {
            return;
        }
        let dir = vk_testtmp::Scratch::dir("end-now");
        let addr = crate::vmm::exec_addr(&dir.join("vsock.sock"), EXEC_PORT);
        let mut child = spawn("sleep", &["3600"]);
        let (waiting, reached) = std::sync::mpsc::channel();
        let far = Instant::now() + Duration::from_secs(3600);
        std::thread::scope(|s| {
            s.spawn(|| {
                waiting.send(()).unwrap();
                wait_power_off(&mut child, far);
            });
            reached.recv().unwrap();
            end_now();
        });
        assert!(Instant::now() < far);
        assert!(child.try_wait().unwrap().is_none(), "only the wait ends");
        // The refused poweroff would be waited on for an hour.
        let wait = Duration::from_secs(3600);
        let killed = power_off_then_kill_within(&mut [("db", &addr, &mut child)], wait);
        assert_eq!(killed, [("db".into(), "asked again to stop".into())]);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn a_guest_that_goes_silent_and_answers_again_has_rebooted() {
        let mut r = Reboots::default();
        // Still up while it shuts down, then gone across the reset, then back.
        let seen: Vec<bool> = [true, true, false, false, true, true]
            .into_iter()
            .map(|answers| r.observe(answers))
            .collect();
        assert_eq!(seen, [false, false, false, false, true, false]);
    }

    #[test]
    fn a_guest_never_heard_from_again_is_not_taken_for_rebooted() {
        let mut r = Reboots::default();
        assert!(![true, false, false].into_iter().any(|a| r.observe(a)));
    }

    const WAIT: Duration = Duration::from_secs(10);

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    fn kill_reason(action: Action) -> String {
        match action {
            Action::Kill(why) => why,
            other => panic!("expected a kill, got {other:?}"),
        }
    }

    #[test]
    fn a_refusing_guest_that_answers_is_asked_and_its_acceptance_waits_for_the_deadline() {
        let t0 = Instant::now();
        let deadline = t0 + STOP_GRACE;
        let mut w = Watch::new(Ok(false), t0, deadline, WAIT);
        assert_eq!(w.until, t0 + WAIT);
        assert_eq!(w.step(at(t0, 1), false, Some(false)), Action::Keep);
        assert_eq!(w.step(at(t0, 2), false, Some(true)), Action::Ask);
        w.asked(Ok(true));
        assert_eq!(w.until, deadline);
        assert_eq!(w.refused, None);
        assert_eq!(w.step(at(t0, 30), false, Some(true)), Action::Keep);
        assert_eq!(
            kill_reason(w.step(deadline, false, None)),
            "did not power off within 60 s"
        );
    }

    #[test]
    fn a_refusing_guest_asked_again_in_vain_is_killed_as_refused() {
        let t0 = Instant::now();
        let mut w = Watch::new(Ok(false), t0, t0 + STOP_GRACE, WAIT);
        assert_eq!(w.step(at(t0, 1), false, Some(true)), Action::Ask);
        w.asked(Err(anyhow::anyhow!("reset")));
        assert_eq!(w.until, t0 + WAIT);
        assert_eq!(
            kill_reason(w.step(t0 + WAIT, false, None)),
            "could not ask its agent (reset)"
        );
    }

    #[test]
    fn an_exit_wins_over_an_expired_watch() {
        let t0 = Instant::now();
        let mut w = Watch::new(Ok(false), t0, t0 + STOP_GRACE, WAIT);
        assert_eq!(w.step(w.until, true, None), Action::Reaped);
    }

    #[test]
    fn the_refused_wait_ends_at_the_deadline() {
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(5);
        assert_eq!(Watch::new(Ok(false), t0, deadline, WAIT).until, deadline);
    }

    #[test]
    fn a_guest_that_never_answers_is_killed_as_refused() {
        let t0 = Instant::now();
        let mut w = Watch::new(Err(anyhow::anyhow!("no agent")), t0, t0 + STOP_GRACE, WAIT);
        assert_eq!(w.step(at(t0, 5), false, Some(false)), Action::Keep);
        assert_eq!(
            kill_reason(w.step(t0 + WAIT, false, Some(false))),
            "could not ask its agent (no agent)"
        );
    }

    #[test]
    fn an_accepting_guest_that_resets_is_asked_again() {
        let t0 = Instant::now();
        let deadline = t0 + STOP_GRACE;
        let mut w = Watch::new(Ok(true), t0, deadline, WAIT);
        let seen: Vec<Action> = [true, false, false, true]
            .into_iter()
            .map(|answers| w.step(at(t0, 1), false, Some(answers)))
            .collect();
        assert_eq!(
            seen,
            [Action::Keep, Action::Keep, Action::Keep, Action::Ask]
        );
        w.asked(Ok(true));
        assert_eq!(w.until, deadline);
        assert_eq!(w.step(at(t0, 2), false, Some(true)), Action::Keep);
    }

    #[test]
    fn an_accepting_guest_whose_vmm_exits_is_reaped_not_asked() {
        let t0 = Instant::now();
        let mut w = Watch::new(Ok(true), t0, t0 + STOP_GRACE, WAIT);
        assert_eq!(w.step(at(t0, 1), false, Some(true)), Action::Keep);
        assert_eq!(w.step(at(t0, 2), false, Some(false)), Action::Keep);
        assert_eq!(w.step(at(t0, 3), true, None), Action::Reaped);
    }

    #[test]
    fn a_failed_ask_after_a_reset_keeps_the_watch_and_names_the_kill() {
        let cases: [(Result<bool>, &str); 2] = [
            (Ok(false), "poweroff refused"),
            (
                Err(anyhow::anyhow!("reset")),
                "could not ask its agent (reset)",
            ),
        ];
        for (outcome, why) in cases {
            let t0 = Instant::now();
            let deadline = t0 + STOP_GRACE;
            let mut w = Watch::new(Ok(true), t0, deadline, WAIT);
            assert_eq!(w.step(at(t0, 1), false, Some(false)), Action::Keep);
            assert_eq!(w.step(at(t0, 2), false, Some(true)), Action::Ask);
            w.asked(outcome);
            assert_eq!(w.until, deadline);
            assert_eq!(w.step(at(t0, 50), false, None), Action::Keep);
            assert_eq!(
                kill_reason(w.step(deadline, false, None)),
                format!("did not power off within 60 s (last re-ask: {why})")
            );
        }
    }

    #[test]
    fn power_off_then_kill_leaves_an_exited_vmm_out_of_the_killed() {
        let addr = crate::vmm::exec_addr(&std::env::temp_dir().join("vsock.sock"), EXEC_PORT);
        let mut child = spawn("true", &[]);
        let _ = child.wait();
        assert!(power_off_then_kill(&mut [("db", &addr, &mut child)]).is_empty());
    }
}
