//! Tied helper subprocesses: children the kernel SIGTERMs when their owning
//! virtkit process dies (PR_SET_PDEATHSIG), so a crashed or kill -9'd owner
//! never leaks a switch, forward or VMM. Used by every foreground owner
//! (`run` and the build path) and the CI job supervisor.
//!
//! What the kernel cannot tie down — a build scratch dir, a staged chunk file — is
//! instead named after the pid that owns it and reclaimed once that pid is gone, so
//! [`pid_alive`] lives here too.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};

/// Path to this executable for re-execing its own subcommands (switch,
/// VMM, forwards). Unlike `std::env::current_exe()`, which returns the *pathname*
/// (and hands back a `…/vk (deleted)` string that fails to exec once the on-disk
/// binary is replaced), `/proc/self/exe` is a magic link the kernel resolves to
/// the inode the process is actually running. So it survives `build.sh` swapping
/// the `vk` binary out from under a live `vk run` (an atomic `mv` over the old
/// path), and it always yields the running driver's own image — never a
/// version-mismatched `vk` newly landed on disk. Do NOT use for a persistent
/// systemd `ExecStart` or a path shown to the user — those need the real on-disk
/// path (`current_exe`).
pub fn self_exe() -> PathBuf {
    PathBuf::from("/proc/self/exe")
}

/// Spawn a tied `vk forward` from the VMM's per-port vsock socket to `host_sock`. The host
/// path stays outside the guest. Both primary and sibling VMs use this shared helper; their
/// owners kill it on teardown. The guest dials only after its agent boots, so no bind wait
/// is needed here.
pub fn spawn_socket_forward(
    vsock: &Path,
    port: u32,
    host_sock: &Path,
    log: &Path,
) -> Result<Child> {
    let listen = vk_core::net::hybrid_socket(vsock, port);
    let logfile = std::fs::File::create(log)
        .with_context(|| format!("creating the socket forward log {}", log.display()))?;
    let mut cmd = Command::new(self_exe());
    cmd.arg("forward")
        .arg("--listen")
        .arg(&listen)
        .arg("--to")
        .arg(host_sock)
        .stdin(Stdio::null())
        .stdout(logfile.try_clone()?)
        .stderr(logfile);
    spawn_tied(cmd)
        .with_context(|| format!("spawning the forward for socket {}", host_sock.display()))
}

/// Spawn a foreground-owned helper tied to this process: a pre-exec hook asks the kernel to
/// SIGTERM the child when its parent dies, so a crashed or `kill -9`'d virtkit cannot leak it
/// (a stuck forward would, e.g., keep this binary's file busy for the next build). For any
/// process that owns its helpers for its whole lifetime — the `run`/build VMs, and the CI job
/// supervisor (itself the one detached process that outlives the short `prepare`, tying every
/// helper to its own death).
///
/// PR_SET_PDEATHSIG ties the death signal to the SPAWNING THREAD, not the process. These
/// helpers are spawned from async code that tokio may run on a blocking-pool thread, which
/// the runtime retires after an idle keepalive — spawning inline would then fire the signal
/// and kill a perfectly healthy guest mid-boot. So the spawn is done from a dedicated
/// process-lifetime thread, leaving the signal tied to a thread that lives exactly as long
/// as virtkit. The caller configures `cmd` (args + stdio) first, then hands it over.
///
/// A `--detach` child (`detach::is_child`) also gives each helper a session of its own. That
/// child stays in the terminal's foreground group until the guest is ready and `setsid`s out
/// of it only then, which moves the child alone: a helper left behind in that group would keep
/// taking the terminal's Ctrl-C/Ctrl-Z after the run detached — `vk dev` goes on working in
/// that group, and so does a script run without job control — and a VMM ends on SIGINT. Off
/// the terminal from the start, the helper hears nothing from it; PDEATHSIG still ties it
/// to this process. So does a process that called [`isolate_helpers`].
pub fn spawn_tied(mut cmd: Command) -> std::io::Result<Child> {
    let isolate = crate::detach::is_child() || ISOLATE.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: `tie`'s hook calls only async-signal-safe functions, so it is valid in a
    // pre-exec hook (which runs in the forked child between fork and exec).
    unsafe {
        cmd.pre_exec(tie(isolate, std::process::id()));
    }
    let (rtx, rrx) = std::sync::mpsc::channel();
    spawner()
        .send((cmd, rtx))
        .expect("vk-helper-spawner thread alive");
    rrx.recv().expect("vk-helper-spawner thread replied")
}

/// Set by [`isolate_helpers`].
static ISOLATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Give each future helper its own session off the terminal, as a `--detach` child does.
/// The run handles terminal Ctrl-C by stopping its guest in order; a VMM killed by the same
/// SIGINT would prevent that shutdown.
pub fn isolate_helpers() {
    ISOLATE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Before exec, call [`die_with_parent`] and give the helper a separate session if `isolate` is set.
/// A freshly forked child is never a process-group leader, so `setsid` cannot fail on it.
fn tie(isolate: bool, owner: u32) -> impl Fn() -> std::io::Result<()> {
    move || {
        // Before exec, the parent's SIGTERM handler could catch the signal without exiting.
        // If the parent ignores or blocks SIGTERM, the helper would still do so after exec.
        // SAFETY: all of these are async-signal-safe, and `set` is initialized before its use.
        let ready = unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::signal(libc::SIGTERM, libc::SIG_DFL) != libc::SIG_ERR
                && libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) == 0
                && (!isolate || libc::setsid() >= 0)
        };
        if !ready {
            return Err(std::io::Error::last_os_error());
        }
        die_with_parent(owner)
    }
}

/// Call this in the child just after `parent` forks. Ask the kernel to send the child
/// SIGTERM when the thread that forked the child exits. Return an error if `parent`
/// has already died because the kernel sends no signal for an earlier death.
/// Async-signal-safe.
pub fn die_with_parent(parent: u32) -> std::io::Result<()> {
    // SAFETY: prctl(2) with this option and getppid(2) take no pointers.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::getppid() } as u32 != parent {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    Ok(())
}

type Reply = std::sync::mpsc::Sender<std::io::Result<Child>>;

/// The one thread every tied helper is spawned from, created on first use.
fn spawner() -> &'static std::sync::mpsc::Sender<(Command, Reply)> {
    static SPAWNER: std::sync::OnceLock<std::sync::mpsc::Sender<(Command, Reply)>> =
        std::sync::OnceLock::new();
    SPAWNER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<(Command, Reply)>();
        std::thread::Builder::new()
            .name("vk-helper-spawner".into())
            .spawn(move || {
                while let Ok((mut cmd, reply)) = rx.recv() {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("spawning the vk-helper-spawner thread");
        tx
    })
}

/// Create the spawner thread now, from a caller still at the driver's own priority. Every
/// helper is forked from it, so a child inherits its scheduling priority rather than the
/// caller's — and a thread first created from inside a deferred build would hand that
/// priority, unrecoverably, to the switch and VMM of every `vk run` guest booted
/// afterwards in the same process. Called from [`crate::prio::pin_shared_threads`].
pub fn pin_spawner() {
    let _ = spawner();
}

/// Whether `pid` is a live process. `kill(pid, 0)` sends no signal — it only reports
/// whether the target exists (`ESRCH` = gone; `EPERM` = alive but not ours, so live).
pub fn pid_alive(pid: u32) -> bool {
    // SAFETY: signal 0 performs only the existence/permission check, delivering nothing.
    if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
        return true;
    }
    // Read errno only on the failure branch: EPERM = alive but not ours; ESRCH = gone.
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Whether the process `pid` is running: there, and not a zombie its parent has yet to reap,
/// which [`pid_alive`] counts as alive.
pub fn pid_running(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        // The state follows the command name, which is parenthesized and may hold anything.
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process that exited but is not reaped yet is not running.
    #[test]
    fn a_zombie_is_not_running() {
        assert!(pid_running(std::process::id()));
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while pid_running(pid) {
            assert!(std::time::Instant::now() < deadline, "{pid} still running");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child.wait().unwrap();
        // The kernel can reuse a reaped PID immediately. Use its exclusive upper bound.
        let pid_max = std::fs::read_to_string("/proc/sys/kernel/pid_max").unwrap();
        assert!(!pid_running(pid_max.trim().parse().unwrap()));
    }

    /// The session id of `pid`, from `/proc/<pid>/stat`.
    fn sid_of(pid: u32) -> u32 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("proc stat");
        // The comm field may hold spaces; the numeric fields follow its closing paren.
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        rest.split_whitespace().nth(3).unwrap().parse().unwrap()
    }

    fn sleep_with(isolate: bool) -> Child {
        let mut cmd = Command::new("sleep");
        cmd.arg("30").stdin(Stdio::null());
        // SAFETY: the hook only calls async-signal-safe functions.
        unsafe { cmd.pre_exec(tie(isolate, std::process::id())) };
        cmd.spawn().expect("spawning sleep")
    }

    /// The helper must not run if its parent is not the process that spawned it.
    #[test]
    fn a_helper_without_its_owner_does_not_start() {
        let mut cmd = Command::new("true");
        // Use PID 0 to simulate a dead parent. The spawning process cannot have PID 0.
        // SAFETY: the hook only calls async-signal-safe functions.
        unsafe { cmd.pre_exec(tie(false, 0)) };
        let err = cmd.status().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
    }

    /// If the parent dies before the request, the child must detect the loss without a signal.
    #[test]
    fn a_parent_that_died_before_the_request_is_noticed() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let (mut answer, to) = std::io::pipe().unwrap();
        let fd = to.as_raw_fd();
        // SAFETY: the two forked processes call only async-signal-safe functions, then exit.
        let parent = unsafe { libc::fork() };
        assert!(parent >= 0);
        if parent == 0 {
            unsafe {
                let parent = libc::getpid();
                if libc::fork() == 0 {
                    while libc::getppid() == parent {
                        libc::usleep(1000);
                    }
                    let noticed = u8::from(die_with_parent(parent as u32).is_err());
                    libc::write(fd, (&raw const noticed).cast(), 1);
                }
                libc::_exit(0);
            }
        }
        drop(to);
        // SAFETY: `parent` is this test's own child.
        unsafe { libc::waitpid(parent, std::ptr::null_mut(), 0) };
        let mut noticed = Vec::new();
        answer.read_to_end(&mut noticed).unwrap();
        assert_eq!(noticed, [1]);
    }

    /// SIGTERM ends a helper even if the process that spawned it ignores and blocks SIGTERM.
    #[test]
    fn a_helper_does_not_inherit_how_sigterm_is_handled() {
        use std::os::unix::process::ExitStatusExt;
        let test = "spawn::tests::a_helper_does_not_inherit_how_sigterm_is_handled";
        if vk_testchild::rerun_alone(test) {
            return;
        }
        // SAFETY: This test runs in a separate process.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        let mut child = sleep_with(false);
        // SAFETY: The kernel cannot reuse the child's PID until the child is reaped.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn an_isolated_helper_leads_its_own_session() {
        let mut child = sleep_with(true);
        assert_eq!(sid_of(child.id()), child.id());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_plain_helper_keeps_its_parents_session() {
        let mut child = sleep_with(false);
        assert_eq!(sid_of(child.id()), sid_of(std::process::id()));
        let _ = child.kill();
        let _ = child.wait();
    }
}
