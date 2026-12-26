//! `vk-agent poweroff` / `vk-agent reboot` — end or restart the guest cleanly. The host runs
//! these over the exec channel where it would otherwise kill the VMM outright, which for the
//! guest is a power cut: every filesystem loses what its page cache still held and is left
//! dirty on disk. What the command does depends on who is PID 1:
//!
//! - systemd gets its poweroff/reboot request ([`SIG_POWEROFF`]/[`SIG_REBOOT`]): units stop,
//!   filesystems unmount.
//! - `vk-agent init` gets the same signal: it terminates the workloads (see [`workloads`]) and
//!   gives them a moment to exit, then stops its service, then ends the machine with every
//!   filesystem frozen clean (`init`'s shutdown path).
//! - Anything else — an entrypoint holding PID 1 — has no shutdown of its own, so it is done
//!   from here: the other processes are terminated and given a moment to exit, then `sync`,
//!   freeze every writable disk filesystem, and end the machine. An init that exits along with
//!   its child (tini, a `sh -c` wrapper) ends the guest before the freeze — PID 1 exiting is a
//!   kernel panic — which leaves things as a kill would have.
//!
//! The command returns as soon as the shutdown is under way; the host waits for the VMM to
//! exit, and kills it after a grace period when it does not.
//!
//! Every guest has ACPI, so a power-off (ACPI S5) ends the VM and a reset (ACPI reset
//! register) restarts it — which the host's VMM keeper relaunches in place.
//! See [`end_machine`].

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// systemd's power-off request is kernel signal 38: `SIGRTMIN+4` with glibc's `SIGRTMIN` of
/// 34. This musl binary uses `SIGRTMIN` 35, so `libc::SIGRTMIN() + 4` would instead be
/// [`SIG_REBOOT`]. A musl-built systemd would use 39, but distributions ship glibc-built
/// systemd. `vk-agent init` handles 38 too, giving the host one request for either init.
pub const SIG_POWEROFF: libc::c_int = 38;

/// systemd's reboot request, `SIGRTMIN+5`. `vk-agent init` handles it too.
pub const SIG_REBOOT: libc::c_int = 39;

/// What the caller asked the guest to do.
#[derive(Clone, Copy)]
pub enum Action {
    PowerOff,
    Reboot,
}

impl Action {
    fn signal(self) -> libc::c_int {
        match self {
            Action::PowerOff => SIG_POWEROFF,
            Action::Reboot => SIG_REBOOT,
        }
    }
}

/// End the VM with `reboot(2)`: ACPI power-off (S5) ends it, ACPI reset restarts it (the host
/// keeper then relaunches the VM in place). Async-signal-safe, so `init` can call it from a
/// signal handler. Never returns.
pub(crate) fn end_machine(action: Action) -> ! {
    let cmd = match action {
        Action::PowerOff => libc::LINUX_REBOOT_CMD_POWER_OFF,
        Action::Reboot => libc::LINUX_REBOOT_CMD_RESTART,
    };
    // SAFETY: reboot(2) has no memory-safety preconditions.
    unsafe { libc::reboot(cmd) };
    // An accepted request never returns. Exit on failure so PID 1 triggers a visible kernel
    // panic rather than hanging.
    std::process::exit(1)
}

/// `vk-agent` writes this file when the guest begins to shut down for a reboot. The exec server, a
/// separate process, reads it to report the reboot. The file holds the boot ID, so a file left in
/// `/run` by an earlier boot is ignored.
const REBOOTING: &str = "/run/vk-rebooting";

const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Record that the guest is shutting down for a reboot. If this fails, the host can take a command
/// that the reboot ended for a command that finished.
pub(crate) fn note_reboot() -> std::io::Result<()> {
    std::fs::write(REBOOTING, std::fs::read(BOOT_ID)?)
}

/// Take back [`note_reboot`]: the guest does not reboot after all.
fn forget_reboot() {
    if let Err(e) = std::fs::remove_file(REBOOTING)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("shutdown: removing {REBOOTING}: {e}");
    }
}

/// Whether the guest is shutting down for a reboot. A reboot that did not go through `vk-agent`,
/// such as `systemctl reboot`, leaves no note: this function then returns `true` only at the very
/// end of systemd's shutdown. [`pending_main`] recognises such a reboot earlier.
pub fn rebooting() -> bool {
    noted_for_this_boot(Path::new(REBOOTING))
        || std::fs::read("/proc/1/cmdline").is_ok_and(|cmdline| is_final_reboot(&cmdline))
}

/// Whether `cmdline`, of PID 1, is `systemd-shutdown reboot`: systemd executes it as the last step
/// of a reboot.
fn is_final_reboot(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|b| *b == 0);
    args.next()
        .is_some_and(|name| name.ends_with(b"systemd-shutdown"))
        && args.next() == Some(b"reboot")
}

/// How long to wait for a shutdown that logind has accepted but that systemd has not started. A
/// service can delay it for as long as logind's `InhibitDelayMaxSec`: 5 seconds by default, but
/// some packages raise it to 30.
const LOGIND_DELAY: Duration = Duration::from_secs(120);

/// How long to ask systemd again after a question that it did not answer. It stops answering
/// shortly before it executes `systemd-shutdown`, which [`rebooting`] recognises.
const SYSTEMD_SILENCE: Duration = Duration::from_secs(5);

/// CLI entry for `vk-agent reboot-pending`: exit with status 0 if the guest is about to reboot or
/// already shutting down for it, else with 1. The host runs it when a command has ended, because
/// `systemctl reboot` returns while the guest still runs.
pub fn pending_main() -> i32 {
    let start = Instant::now();
    // Since the first failure, not the last answer: a question can take seconds to fail.
    let mut silent_since = None;
    loop {
        if rebooting() {
            return 0;
        }
        if !pid1_is_systemd() {
            return 1;
        }
        // Before systemd: a delayed shutdown that begins between the two questions then shows in
        // systemd's answer, even if it has already stopped D-Bus.
        let preparing = logind_prepares_shutdown();
        let shown = ask_systemd(&[
            "systemctl",
            "show",
            "--property=Id,Job,ActiveState",
            "reboot.target",
            "shutdown.target",
        ]);
        match shown.as_deref().map(Shutdown::of) {
            Some(Shutdown::Reboot) => return 0,
            Some(Shutdown::Other) => return 1,
            Some(Shutdown::None) => {
                silent_since = None;
                if !preparing || start.elapsed() >= LOGIND_DELAY {
                    return 1;
                }
            }
            None => {
                if silent_since.get_or_insert_with(Instant::now).elapsed() >= SYSTEMD_SILENCE {
                    return i32::from(!rebooting());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether logind has accepted a shutdown, of any kind, and has not passed it on to systemd yet.
fn logind_prepares_shutdown() -> bool {
    let answer = ask_systemd(&[
        "busctl",
        // Do not start logind only to ask it.
        "--auto-start=no",
        "call",
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.DBus.Properties",
        "Get",
        "ss",
        "org.freedesktop.login1.Manager",
        "PreparingForShutdown",
    ]);
    answer.is_some_and(|answer| answer.trim() == "v b true")
}

/// The shutdown that systemd has begun.
#[derive(Debug, PartialEq)]
enum Shutdown {
    None,
    Reboot,
    /// A power-off, for example.
    Other,
}

impl Shutdown {
    /// Read the output of `systemctl show` for `reboot.target` and `shutdown.target`. Every kind of
    /// shutdown starts `shutdown.target`, and a reboot starts both.
    fn of(shown: &str) -> Self {
        let begun = |id: &str| {
            (shown.split("\n\n"))
                .filter(|unit| {
                    unit.lines()
                        .any(|line| line.strip_prefix("Id=") == Some(id))
                })
                .flat_map(str::lines)
                .any(|line| match line.split_once('=') {
                    Some(("Job", job)) => job.parse().is_ok_and(|job: u32| job != 0),
                    Some(("ActiveState", state)) => state == "active",
                    _ => false,
                })
        };
        if begun("reboot.target") {
            Shutdown::Reboot
        } else if begun("shutdown.target") {
            Shutdown::Other
        } else {
            Shutdown::None
        }
    }
}

/// The output of the systemd tool `argv`, or `None` if it fails or does not answer in time.
fn ask_systemd(argv: &[&str]) -> Option<String> {
    const LIMIT: Duration = Duration::from_secs(5);
    const PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";
    let mut child = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .env("PATH", PATH)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // The answer is a few lines, which the pipe holds until the tool has exited.
    let deadline = Instant::now() + LIMIT;
    while let Ok(None) = child.try_wait() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().ok()?;
    (out.status.success()).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn noted_for_this_boot(note: &Path) -> bool {
    match (std::fs::read(note), std::fs::read(BOOT_ID)) {
        (Ok(noted), Ok(id)) => noted == id,
        _ => false,
    }
}

/// Grace period after SIGTERM for processes no init stops in order: every process without an
/// init, the workloads before `vk-agent init` stops its service. Shorter than that service's
/// 20 seconds, so the two together stay well inside the host's own stop grace.
pub(crate) const TERM_GRACE: Duration = Duration::from_secs(10);

/// CLI entry for `vk-agent poweroff` / `vk-agent reboot`. Returns the process exit code.
pub fn main(action: Action, args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: vk-agent poweroff|reboot");
        return 2;
    }
    // Neither branch below can do its job unprivileged: PID 1 can be neither signalled nor,
    // when it is `vk-agent init`, identified (`/proc/1/exe` is root-only), and the init-less
    // shutdown would terminate this user's own processes, then fail to freeze or end the
    // machine and still report success. Refuse, so the caller falls back to its own stop.
    // SAFETY: geteuid(2) has no failure mode.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("shutdown: not root");
        return 1;
    }
    if matches!(action, Action::Reboot) {
        // No logger is installed for this subcommand.
        if let Err(e) = note_reboot() {
            eprintln!("shutdown: recording the reboot in {REBOOTING}: {e}");
        }
    }
    if pid1_is_systemd() || pid1_is_this_agent() {
        // SAFETY: plain kill(2).
        if unsafe { libc::kill(1, action.signal()) } != 0 {
            eprintln!(
                "shutdown: signalling PID 1: {}",
                std::io::Error::last_os_error()
            );
            forget_reboot();
            return 1;
        }
        return 0;
    }
    // With no init to ask, detach shutdown so this command can report success. Collect its
    // ancestors now to spare the exec server relaying that status; after this command exits,
    // the child is reparented to PID 1 and can no longer discover them through `getppid`.
    let spare = ancestors();
    // A new session avoids the exec server's process-group kill when its client disconnects.
    // Closing stdio prevents the server from waiting on inherited pipes.
    // SAFETY: fork(2); the child only calls async-signal-safe functions before it is on its
    // own, and `shutdown_here` never returns.
    match unsafe { libc::fork() } {
        -1 => {
            eprintln!("shutdown: fork: {}", std::io::Error::last_os_error());
            forget_reboot();
            1
        }
        0 => {
            // SAFETY: raw syscalls on this process's own session and descriptors.
            unsafe {
                libc::setsid();
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                if null >= 0 {
                    libc::dup2(null, 0);
                    libc::dup2(null, 1);
                    libc::dup2(null, 2);
                    libc::close(null);
                }
            }
            shutdown_here(action, &spare)
        }
        _ => 0,
    }
}

/// Apply systemd's `sd_booted()` test, then check comm for early boot.
fn pid1_is_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
        || std::fs::read_to_string("/proc/1/comm").is_ok_and(|c| c.trim() == "systemd")
}

/// Whether PID 1 is this binary (`vk-agent init`). Compare inode identity because initramfs
/// `/init` and `/proc/self/exe` can name the same file differently or not at all after pivot.
fn pid1_is_this_agent() -> bool {
    match (
        std::fs::metadata("/proc/1/exe"),
        std::fs::metadata("/proc/self/exe"),
    ) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// This process and its ancestors through PID 1, nearest first. Stop on unreadable status or
/// after 64 entries so a corrupt parent chain cannot loop.
fn ancestors() -> Vec<libc::pid_t> {
    // SAFETY: getpid(2).
    let mut pid = unsafe { libc::getpid() };
    let mut chain = Vec::new();
    while pid > 1 && chain.len() < 64 {
        chain.push(pid);
        match proc_status(pid) {
            Some((ppid, _)) => pid = ppid,
            None => break,
        }
    }
    chain.push(1);
    chain
}

/// Terminate every process except `spare` and this one, wait up to [`TERM_GRACE`], sync and
/// freeze filesystems, then end the machine. Never returns.
fn shutdown_here(action: Action, spare: &[libc::pid_t]) -> ! {
    // SAFETY: getpid(2).
    let me = unsafe { libc::getpid() };
    let spare: Vec<libc::pid_t> = spare.iter().copied().chain([me]).collect();
    terminate(|| {
        processes()
            .into_iter()
            .map(|p| p.pid)
            .filter(|pid| !spare.contains(pid))
            .collect()
    });
    // SAFETY: sync(2).
    unsafe { libc::sync() };
    for mnt in writable_disk_mounts() {
        crate::fsfreeze::freeze_for_poweroff(&mnt);
    }
    crate::fsfreeze::freeze_for_poweroff(c"/");
    end_machine(action)
}

/// `vk-agent init`'s first stop step, run as PID 1: terminate the [`workloads`] around
/// `service` (0 for none) and wait up to [`TERM_GRACE`] for them to exit.
pub(crate) fn terminate_workloads(service: libc::pid_t) {
    terminate(|| workloads(&processes(), service));
}

/// SIGTERM what `targets` lists, then wait up to [`TERM_GRACE`] until it lists nothing. Each
/// poll signals what has appeared since, such as a new exec session or a child forked from a
/// TERM trap, so it cannot hold the whole grace unsignalled.
fn terminate(targets: impl Fn() -> Vec<libc::pid_t>) {
    let deadline = Instant::now() + TERM_GRACE;
    let mut signalled = HashSet::new();
    loop {
        let live = targets();
        if live.is_empty() || Instant::now() >= deadline {
            return;
        }
        // A pid recycled within the grace is not signalled again: negligible with pid_max's
        // default range.
        for pid in live.into_iter().filter(|pid| signalled.insert(*pid)) {
            // SAFETY: plain kill(2); a process gone meanwhile is an ESRCH we ignore.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A live userspace process other than PID 1.
struct Proc {
    pid: libc::pid_t,
    ppid: libc::pid_t,
    /// Runs PID 1's own binary (same device and inode).
    init_exe: bool,
}

/// Live userspace processes other than PID 1. Exclude PID 2, its kernel-thread children, and
/// zombies; an init that does not reap would otherwise make every wait exhaust the grace.
fn processes() -> Vec<Proc> {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let exe = |pid: libc::pid_t| {
        std::fs::metadata(format!("/proc/{pid}/exe"))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    let init = exe(1);
    procs
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 2)
        .filter_map(|pid| {
            let (ppid, state) = proc_status(pid)?;
            (ppid != 2 && state != 'Z').then(|| Proc {
                pid,
                ppid,
                init_exe: init.is_some() && exe(pid) == init,
            })
        })
        .collect()
}

/// What `vk-agent init` terminates before it stops its service: the commands the host runs
/// over the exec channel, the daemons they started — everything in `procs` but `service` and
/// its descendants, which get the service's own stop, and every process running init's
/// binary. Those are its helpers (the exec server, network bridges, forwarders, samplers),
/// which workloads may flush through on SIGTERM, and the agent commands the host runs, such as
/// `vk atop` watching the shutdown or the power-off request itself; the power-off ends them.
/// A service descendant reparented to PID 1 (a daemonizing entrypoint's daemon) is no longer
/// in the service's tree: it is a workload, signalled before the entrypoint's own stop.
fn workloads(procs: &[Proc], service: libc::pid_t) -> Vec<libc::pid_t> {
    let parent: HashMap<libc::pid_t, libc::pid_t> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    // Walk up at most 64 parents so a corrupt chain cannot loop.
    let in_service = |mut pid| {
        for _ in 0..64 {
            if pid == service {
                return true;
            }
            match parent.get(&pid) {
                Some(&ppid) => pid = ppid,
                None => return false,
            }
        }
        false
    };
    procs
        .iter()
        .filter(|p| !p.init_exe && !(service > 0 && in_service(p.pid)))
        .map(|p| p.pid)
        .collect()
}

/// Read a process's parent and one-letter state (`R`, `S`, `Z`, …), or `None` once it is gone.
/// Parse bytes because a truncated multibyte comm can make `Name:` invalid UTF-8.
fn proc_status(pid: libc::pid_t) -> Option<(libc::pid_t, char)> {
    parse_status(&std::fs::read(format!("/proc/{pid}/status")).ok()?)
}

fn parse_status(status: &[u8]) -> Option<(libc::pid_t, char)> {
    let field = |name: &[u8]| {
        status
            .split(|b| *b == b'\n')
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim_ascii())
    };
    let ppid = std::str::from_utf8(field(b"PPid:")?).ok()?.parse().ok()?;
    let state = char::from(*field(b"State:")?.first()?);
    Some((ppid, state))
}

/// Writable block-device mount points other than root from `/proc/self/mounts`. Freeze root
/// separately and last.
fn writable_disk_mounts() -> Vec<CString> {
    let Ok(mounts) = std::fs::read("/proc/self/mounts") else {
        return Vec::new();
    };
    writable_disk_mounts_in(&mounts)
}

fn writable_disk_mounts_in(mounts: &[u8]) -> Vec<CString> {
    mounts
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let mut f = line.split(|b| *b == b' ').filter(|f| !f.is_empty());
            let (src, mnt, _fstype, opts) = (f.next()?, f.next()?, f.next()?, f.next()?);
            (src.starts_with(b"/dev/")
                && mnt != b"/"
                && opts.split(|b| *b == b',').any(|o| o == b"rw"))
            .then(|| CString::new(unescape_mount_field(mnt)).ok())
            .flatten()
        })
        .collect()
}

/// Decode `/proc/self/mounts` escapes for space, tab, newline, and backslash. Preserve other
/// backslash sequences.
fn unescape_mount_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let octal = tail.get(..3).and_then(|digits| {
            digits.iter().try_fold(0u32, |acc, d| {
                (b'0'..=b'7')
                    .contains(d)
                    .then(|| acc * 8 + u32::from(d - b'0'))
            })
        });
        match octal.and_then(|v| u8::try_from(v).ok()) {
            Some(v) => {
                out.push(v);
                rest = tail.get(3..).unwrap_or_default();
            }
            None => out.push(b'\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_error_on_arguments() {
        assert_eq!(main(Action::PowerOff, &["now".to_string()]), 2);
        assert_eq!(main(Action::Reboot, &["now".to_string()]), 2);
    }

    #[test]
    fn refuses_unprivileged() {
        // SAFETY: geteuid(2).
        if unsafe { libc::geteuid() } == 0 {
            // As root, main would really shut the machine down.
            return;
        }
        assert_eq!(main(Action::PowerOff, &[]), 1);
        assert_eq!(main(Action::Reboot, &[]), 1);
    }

    #[test]
    fn a_reboot_is_noted_for_its_own_boot_only() {
        let t = crate::testtmp::root().join(format!("rebooting-{}", std::process::id()));
        assert!(!noted_for_this_boot(&t), "no note");
        std::fs::write(&t, "another boot").unwrap();
        assert!(!noted_for_this_boot(&t));
        std::fs::copy(BOOT_ID, &t).unwrap();
        assert!(noted_for_this_boot(&t));
        std::fs::remove_file(&t).unwrap();
    }

    #[test]
    fn a_systemd_reboot_is_told_from_a_power_off() {
        let shown = |reboot: &str, shutdown: &str| {
            Shutdown::of(&format!(
                "Id=reboot.target\n{reboot}\n\nId=shutdown.target\n{shutdown}\n"
            ))
        };
        let (idle, queued) = ("ActiveState=inactive", "Job=412\nActiveState=inactive");
        assert_eq!(shown(queued, queued), Shutdown::Reboot);
        assert_eq!(shown("ActiveState=active", queued), Shutdown::Reboot);
        assert_eq!(shown(idle, queued), Shutdown::Other);
        assert_eq!(shown(idle, idle), Shutdown::None);
        assert_eq!(shown("Job=0\nActiveState=inactive", idle), Shutdown::None);
    }

    #[test]
    fn the_last_step_of_a_systemd_reboot_is_recognised() {
        let is = |argv: &[&str]| is_final_reboot(argv.join("\0").as_bytes());
        let shutdown = "/usr/lib/systemd/systemd-shutdown";
        assert!(is(&[shutdown, "reboot", "--log-level", "6"]));
        assert!(!is(&[shutdown, "poweroff"]));
        assert!(!is(&["/sbin/init", "reboot"]));
    }

    #[test]
    fn action_maps_to_its_pid1_signal() {
        assert_eq!(Action::PowerOff.signal(), SIG_POWEROFF);
        assert_eq!(Action::Reboot.signal(), SIG_REBOOT);
    }

    #[test]
    fn pid1_is_not_this_test_runner() {
        // The test runner is not PID 1; inode comparison must return false without error.
        assert!(!pid1_is_this_agent());
    }

    #[test]
    fn ancestors_start_at_this_process_and_end_at_pid1() {
        let chain = ancestors();
        // SAFETY: getpid(2).
        assert_eq!(chain.first(), Some(&unsafe { libc::getpid() }));
        assert_eq!(chain.last(), Some(&1));
    }

    #[test]
    fn processes_lists_this_one_but_not_pid1() {
        // SAFETY: getpid(2).
        let me = unsafe { libc::getpid() };
        let procs = processes();
        assert!(procs.iter().any(|p| p.pid == me));
        assert!(procs.iter().all(|p| p.pid > 2));
    }

    #[test]
    fn workloads_spare_init_binary_and_the_service_tree() {
        let proc = |pid, ppid, init_exe| Proc {
            pid,
            ppid,
            init_exe,
        };
        let procs = [
            proc(10, 1, true),   // exec server
            proc(11, 1, true),   // network bridge
            proc(20, 10, false), // a command the host ran
            proc(21, 20, false), // its child
            proc(22, 1, false),  // a daemon it started, reparented to PID 1
            proc(23, 10, true),  // an agent command the host ran (`vk atop`, the power-off)
            proc(24, 23, false), // a process that command started
            proc(30, 1, false),  // the service
            proc(31, 30, false), // its worker
            proc(32, 31, false), // and that worker's child
            proc(33, 1, false),  // a daemon the service started, reparented to PID 1
            proc(40, 99, false), // parent gone from the table meanwhile
        ];
        assert_eq!(workloads(&procs, 30), [20, 21, 22, 24, 33, 40]);
        // Without a service, only init's binary is spared.
        assert_eq!(workloads(&procs, 0), [20, 21, 22, 24, 30, 31, 32, 33, 40]);
    }

    #[test]
    fn workloads_survive_a_parent_cycle() {
        let procs = [
            Proc {
                pid: 5,
                ppid: 6,
                init_exe: false,
            },
            Proc {
                pid: 6,
                ppid: 5,
                init_exe: false,
            },
        ];
        assert_eq!(workloads(&procs, 30), [5, 6]);
    }

    #[test]
    fn parse_status_reads_parent_and_state() {
        let status =
            b"Name:\tsleep\nUmask:\t0022\nState:\tZ (zombie)\nTgid:\t42\nPid:\t42\nPPid:\t7\n";
        assert_eq!(parse_status(status), Some((7, 'Z')));
        // Parse fields even when TASK_COMM_LEN truncates comm mid-character.
        assert_eq!(
            parse_status(b"Name:\tcaf\xc3\nState:\tS (sleeping)\nPPid:\t12\n"),
            Some((12, 'S'))
        );
        assert_eq!(parse_status(b"Name:\tx\nPPid:\t1\n"), None);
        assert_eq!(parse_status(b"State:\tS (sleeping)\n"), None);
    }

    #[test]
    fn writable_disk_mounts_keeps_rw_block_devices_but_the_root() {
        let mounts = b"/dev/vda / ext4 rw,relatime 0 0\n\
            proc /proc proc rw,nosuid 0 0\n\
            /dev/vdb /data ext4 rw,nosuid,nodev 0 0\n\
            /dev/vdc /ro ext4 ro,relatime 0 0\n\
            tmpfs /tmp tmpfs rw 0 0\n\
            /dev/vdd /with\\040space ext4 rw 0 0\n\
            /dev/vde /cache ext4 rw 0 0\n";
        let got = writable_disk_mounts_in(mounts);
        assert_eq!(got, [c"/data", c"/with space", c"/cache"]);
    }

    #[test]
    fn unescape_mount_field_decodes_octal_only() {
        assert_eq!(unescape_mount_field(b"/a\\040b\\011c"), b"/a b\tc");
        assert_eq!(unescape_mount_field(b"/a\\134b"), b"/a\\b");
        // Preserve non-octal and truncated escapes.
        assert_eq!(unescape_mount_field(b"/a\\x\\04"), b"/a\\x\\04");
        assert_eq!(unescape_mount_field(b"/a\\999"), b"/a\\999");
    }
}
