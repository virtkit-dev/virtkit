//! Resetting a node: once it has drained, stop whatever this user still runs from past jobs,
//! clear what they left, validate, and return to the state the node was in.
//!
//! What is cleared is what a job leaves behind, and nothing a job needs to run faster next
//! time unless asked: the job dirs under `<state_dir>/jobs` (whatever a failed cleanup kept —
//! overlays, logs, sockets, a network lease), the host checkouts no job uses and the staging
//! dirs of builds and pulls no job runs any more; the materialized images under
//! `<state_dir>/{registry,docker,build}` only with `images`. The build cache's registry store
//! is never touched. An entry of `<state_dir>/jobs` that is not a directory, a symlink
//! included, is removed as itself and never followed. Validation is an update's: `vk check`'s
//! gate and `[node] validate`, then a session with the hub. A node that does not pass stays
//! drained, for an operator to look at, rather than take jobs.
//!
//! What is stopped is what the executor starts for a job and nothing else: a process of this
//! user whose binary is a `vk` — this one, the installed one, a release under the node dir, or
//! any file named `vk` — a `cloud-hypervisor` or a `virtiofsd`, and whose arguments name a
//! path inside one of the job dirs, whole or as a `--flag=<path>` value. A shell or a `tail` of
//! a job's log is left alone. Hold each process before inspection and check for exit
//! afterwards. A pidfd keeps signals tied to that process. The start-time fallback can
//! miss PID reuse within a clock tick or between the check and `kill(2)`.
//! Fail before cleanup if a process survives `SIGKILL`, if listing `/proc` fails, or if
//! a required entry is unreadable. Skip processes known to have exited or to belong to
//! another user.

use std::collections::HashSet;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use vk_hub_proto::{NodeState, Outcome, UpdatePhase};

use super::core::Core;
use super::state::Work;
use crate::config::Config;
use crate::held::Held;

/// How long what is signalled has to exit before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// How long what is killed has to exit before the reset fails, its job dirs left.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// How long a validated node waits for a session with the hub before the reset fails.
const HUB_WAIT: Duration = Duration::from_secs(600);

/// Carry the reset under way through `state`: clear in maintenance, then validate.
pub async fn run(core: &Core, cfg: &Arc<Config>, state: NodeState) {
    let images = match core.persisted().job.map(|j| j.work) {
        Some(Work::Reset { images }) => images,
        _ => return,
    };
    let ended = if state == NodeState::Maintenance {
        let clearing = cfg.clone();
        let cleared = match Binaries::of(core) {
            Ok(ours) => tokio::task::spawn_blocking(move || clear(&clearing, images, &ours))
                .await
                .map_err(|e| anyhow!("clearing the node: {e}"))
                .and_then(|r| r),
            Err(e) => Err(e),
        };
        match cleared {
            Ok(said) => {
                say!("reset: {said}; validating");
                core.change(|p| p.state = NodeState::Validating)
            }
            Err(e) => {
                say!("the reset failed: {e:#}");
                stay_drained(core, format!("{e:#}"))
            }
        }
    } else {
        match validated(core, cfg).await {
            Ok(()) => {
                say!("reset: validated");
                core.change(|p| {
                    p.end_job(Outcome::Done, UpdatePhase::Done);
                })
            }
            Err(why) => {
                say!("the reset's validation failed: {why}");
                stay_drained(core, why)
            }
        }
    };
    if let Err(e) = ended {
        say!("{e:#}");
    }
}

/// `vk check`'s gate and `[node] validate`, then a session with the hub.
async fn validated(core: &Core, cfg: &Arc<Config>) -> Result<(), String> {
    super::update::validate(cfg)
        .await
        .map_err(|why| format!("validation failed: {why}"))?;
    let mut connected = core.connected();
    match tokio::time::timeout(HUB_WAIT, connected.wait_for(|&up| up)).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(format!(
            "the hub was not reached within {}s of validating",
            HUB_WAIT.as_secs()
        )),
    }
}

/// End the reset as failed with `message`, the node left drained.
fn stay_drained(core: &Core, message: String) -> Result<()> {
    core.change(|p| {
        p.end_job_in(
            Outcome::Failed { message },
            UpdatePhase::Failed,
            Some(NodeState::Drained),
        );
    })
}

/// The binaries whose processes a reset may stop beside those named `vk`, `cloud-hypervisor`
/// and `virtiofsd`: by device and inode, by the path of one gone from its place, and anything
/// run from the node's releases dir.
struct Binaries {
    files: HashSet<(u64, u64)>,
    /// Binaries no longer at their path, and the releases dir, matched as the path a process's
    /// `/proc/<pid>/exe` names, ` (deleted)` or not.
    paths: Vec<PathBuf>,
    releases: Option<PathBuf>,
}

impl Binaries {
    /// This `vk`, the installed one, and every release under the node dir. A release is named
    /// by its SHA-256, not `vk`, so one missed here would leave its processes running and their
    /// job dirs removed under them: any error reading these is the reset's. A file gone from
    /// its path (a release pruned meanwhile, an installed binary replaced) is no error: a
    /// process still running it names that path, and a release any path in the releases dir.
    fn of(core: &Core) -> Result<Self> {
        Self::of_files(core.persisted().installed, &core.dir().join("releases"))
    }

    /// [`Binaries::of`] for the installed binary `installed` and releases dir `releases`.
    fn of_files(installed: Option<PathBuf>, releases: &Path) -> Result<Self> {
        let mut files = vec![PathBuf::from("/proc/self/exe")];
        files.extend(installed);
        match std::fs::read_dir(releases) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.with_context(|| format!("listing {}", releases.display()))?;
                    files.push(entry.path());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("listing {}", releases.display())),
        }
        let mut out = Binaries {
            files: HashSet::new(),
            paths: Vec::new(),
            releases: Some(releases.to_path_buf()),
        };
        for f in files {
            match std::fs::metadata(&f) {
                Ok(m) => {
                    out.files.insert((m.dev(), m.ino()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => out.paths.push(f),
                Err(e) => return Err(e).with_context(|| format!("inspecting {}", f.display())),
            }
        }
        Ok(out)
    }

    /// Whether process `pid` runs one of them. One gone, or with no binary (a kernel thread),
    /// runs none; one whose binary cannot be read is an error.
    fn cover(&self, pid: i32) -> std::io::Result<bool> {
        let exe = format!("/proc/{pid}/exe");
        // The file the process runs, deleted or not: the link is magic, not a path.
        if let Some(m) = unless_gone(std::fs::metadata(&exe))?
            && self.files.contains(&(m.dev(), m.ino()))
        {
            return Ok(true);
        }
        let Some(path) = unless_gone(std::fs::read_link(&exe))? else {
            return Ok(false);
        };
        let bytes = path.as_os_str().as_encoded_bytes();
        let bytes = bytes.strip_suffix(b" (deleted)").unwrap_or(bytes);
        let at = Path::new(std::ffi::OsStr::from_bytes(bytes));
        if self.paths.iter().any(|p| p == at)
            || self
                .releases
                .as_deref()
                .is_some_and(|r| at.parent() == Some(r))
        {
            return Ok(true);
        }
        let name = bytes.rsplit(|&b| b == b'/').next();
        Ok(matches!(
            name,
            Some(b"vk" | b"cloud-hypervisor" | b"virtiofsd")
        ))
    }
}

/// Stop past jobs' leftovers, release their network leases, and remove their dirs, idle host
/// checkouts and dead builds' staging dirs. With `images`, also sweep materialized images.
/// Return a text summary.
fn clear(cfg: &Config, images: bool, ours: &Binaries) -> Result<String> {
    let jobs = cfg.state_dir().join("jobs");
    let JobsDir { dirs, strays } = job_dirs(&jobs)?;
    let (stopped, survivors) = stop_leftovers(&dirs, ours)?;
    if !survivors.is_empty() {
        let pids: Vec<_> = survivors.iter().map(i32::to_string).collect();
        anyhow::bail!(
            "pid {} still running after SIGKILL; nothing was removed",
            pids.join(", ")
        );
    }
    for stray in &strays {
        match std::fs::remove_file(stray) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", stray.display())),
        }
    }
    let mut removed = 0;
    for dir in &dirs {
        if let Some(id) = dir.file_name().and_then(|n| n.to_str()) {
            crate::net::release_lease(&jobs.join(".net"), dir, id);
        }
        match std::fs::remove_dir_all(dir) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
        }
    }
    crate::checkout::gc_idle(&cfg.checkout_root(), Duration::ZERO);
    if images {
        let state = cfg.state_dir();
        let registry = state.join("registry");
        crate::image::gc_idle(&registry, Duration::ZERO);
        crate::image::sweep_chunks(&registry);
        for tier in ["docker", "build"] {
            crate::image::gc_idle(&state.join(tier), Duration::ZERO);
        }
    }
    crate::image::sweep_orphaned_staging(cfg.state_dir(), crate::image::Leftovers::Name);
    // The sweeps say themselves what they evicted; a tree in use is left.
    Ok(format!(
        "stopped {stopped} process(es) left by past jobs, removed {removed} of {} job dir(s){}, \
         swept the host checkouts no job uses{}",
        dirs.len(),
        match strays.len() {
            0 => String::new(),
            n => format!(" and {n} other entr{}", if n == 1 { "y" } else { "ies" }),
        },
        if images {
            " and the materialized images"
        } else {
            ""
        }
    ))
}

/// What is under `<state_dir>/jobs` beside the dot-entries, which are shared state.
#[derive(Default)]
struct JobsDir {
    /// The job dirs: the directories, never followed through a symlink.
    dirs: Vec<PathBuf>,
    /// Anything else — a file, a symlink — removed as itself.
    strays: Vec<PathBuf>,
}

fn job_dirs(jobs: &Path) -> Result<JobsDir> {
    let entries = match std::fs::read_dir(jobs) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(JobsDir::default()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", jobs.display())),
    };
    let mut out = JobsDir::default();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", jobs.display()))?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let kind = entry
            .file_type()
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if kind.is_dir() {
            out.dirs.push(entry.path());
        } else {
            out.strays.push(entry.path());
        }
    }
    Ok(out)
}

/// Signal what [`leftovers`] finds, and kill what has not exited after [`STOP_GRACE`]. How
/// many there were, and the pids of those still alive [`KILL_WAIT`] after being killed.
fn stop_leftovers(dirs: &[PathBuf], ours: &Binaries) -> Result<(usize, Vec<i32>)> {
    let found = leftovers(dirs, ours)?;
    // A signal that fails leaves the process running, which the waits below report.
    for p in &found {
        let _ = p.signal(libc::SIGTERM);
    }
    let deadline = Instant::now() + STOP_GRACE;
    let mut survivors = Vec::new();
    for p in &found {
        if !p.gone(deadline.saturating_duration_since(Instant::now())) {
            say!(
                "reset: killing pid {}, still running {}s after it was told to stop",
                p.pid(),
                STOP_GRACE.as_secs()
            );
            let _ = p.signal(libc::SIGKILL);
            if !p.gone(KILL_WAIT) {
                survivors.push(p.pid());
            }
        }
    }
    Ok((found.len(), survivors))
}

/// Whether one of `args` names a path inside one of `dirs`, whole or as the value of a
/// `--flag=`, compared as bytes and at a component boundary: `/jobs/12` is not inside
/// `/jobs/123`.
fn names_a_job_dir(args: &[u8], dirs: &[PathBuf]) -> bool {
    args.split(|&b| b == 0).any(|arg| {
        let value = arg
            .iter()
            .position(|&b| b == b'=')
            .and_then(|at| arg.get(at + 1..))
            .filter(|_| arg.starts_with(b"-"));
        [Some(arg), value].into_iter().flatten().any(|v| {
            dirs.iter().any(|d| {
                v.strip_prefix(d.as_os_str().as_encoded_bytes())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
            })
        })
    })
}

/// `r`, a read of a process's `/proc` entry, or `None` when the process is gone (`ENOENT`,
/// or `ESRCH` from an entry opened before it went).
fn unless_gone<T>(r: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Match `uid`, a job directory in the arguments and a binary in `ours`. Ignore vanished
/// processes and propagate other read errors. Check arguments first because even this
/// user's undumpable processes (such as `ssh-agent`) can hide their executable path
/// while leaving their arguments readable.
fn job_process(pid: i32, uid: u32, dirs: &[PathBuf], ours: &Binaries) -> std::io::Result<bool> {
    let Some(meta) = unless_gone(std::fs::metadata(format!("/proc/{pid}")))? else {
        return Ok(false);
    };
    if meta.uid() != uid {
        return Ok(false);
    }
    let Some(args) = unless_gone(std::fs::read(format!("/proc/{pid}/cmdline")))? else {
        return Ok(false);
    };
    Ok(names_a_job_dir(&args, dirs) && ours.cover(pid)?)
}

/// Hold each candidate before [`job_process`] inspects it and retain only live matches.
/// Listing, inspection or hold failures could hide a process still using its job
/// directory. Abort unless the process has gone or belongs to another user.
fn leftovers(dirs: &[PathBuf], ours: &Binaries) -> Result<Vec<Held>> {
    if dirs.is_empty() {
        return Ok(Vec::new());
    }
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let own = std::process::id();
    let listing = "listing /proc to find what past jobs left";
    let procs = std::fs::read_dir("/proc").context(listing)?;
    let mut out = Vec::new();
    for entry in procs {
        let entry = entry.context(listing)?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if u32::try_from(pid).ok() == Some(own) {
            continue;
        }
        let held = match Held::open(pid) {
            Ok(Some(held)) => held,
            Ok(None) => continue,
            // Another user's process may be unreadable here; one of this user's must not be,
            // nor one whose owner cannot be read.
            Err(e) => match unless_gone(std::fs::metadata(format!("/proc/{pid}"))) {
                Ok(None) => continue,
                Ok(Some(m)) if m.uid() != uid => continue,
                Ok(Some(_)) => return Err(e).with_context(|| format!("holding pid {pid}")),
                Err(e) => return Err(e).with_context(|| format!("inspecting pid {pid}")),
            },
        };
        let stop =
            job_process(pid, uid, dirs, ours).with_context(|| format!("inspecting pid {pid}"))?;
        // Alive once looked at, it held `pid` all along: what was read was its own.
        if stop && !held.gone(Duration::ZERO) {
            out.push(held);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a leftover job process is made of here: this test binary — a binary a reset
    /// stops, being the running `vk`'s own — waiting, with a job dir among its arguments.
    #[test]
    #[ignore = "a stand-in process for the reset tests, run by them"]
    fn stand_in() {
        std::thread::sleep(Duration::from_secs(60));
    }

    fn spawn_stand_in(arg: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "node::reset::tests::stand_in"])
            .arg(arg)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    fn ours() -> Binaries {
        let me = std::fs::metadata("/proc/self/exe").unwrap();
        Binaries {
            files: HashSet::from([(me.dev(), me.ino())]),
            paths: Vec::new(),
            releases: None,
        }
    }

    #[test]
    fn a_job_dir_is_named_whole_or_as_a_flag_s_value() {
        let dirs = vec![PathBuf::from("/s/jobs/123")];
        let named = |args: &[&str]| names_a_job_dir(args.join("\0").as_bytes(), &dirs);
        assert!(named(&["virtiofsd", "--socket-path=/s/jobs/123/vfsd.sock"]));
        assert!(named(&["vk", "gitlab", "supervise", "/s/jobs/123"]));
        assert!(named(&[
            "cloud-hypervisor",
            "--api-socket",
            "/s/jobs/123/api.sock"
        ]));
        assert!(!named(&["virtiofsd", "--shared-dir=/s/jobs/1234/root"]));
        assert!(!named(&["tail", "/s/jobs/12/log"]));
        assert!(!named(&["x=/s/jobs/123"]));
    }

    #[test]
    fn what_a_job_dir_left_running_is_stopped_and_the_dir_and_its_lease_removed() {
        let root = std::env::temp_dir().join(format!("vk-node-reset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let jobs = root.join("jobs");
        for d in ["123", "12", ".net"] {
            std::fs::create_dir_all(jobs.join(d)).unwrap();
        }
        std::fs::write(jobs.join("123").join("net.lease"), "vk3\n").unwrap();
        std::fs::write(jobs.join(".net").join("vk3.lock"), "123").unwrap();
        std::fs::write(jobs.join(".net").join("vk4.lock"), "999").unwrap();
        let mut child = spawn_stand_in(&jobs.join("123").join("sock"));
        // A process of another binary naming the job dir — a shell, a tail — is left.
        let mut shell = std::process::Command::new("sh")
            .args(["-c", "while :; do sleep 1; done"])
            .arg(jobs.join("123"))
            .spawn()
            .unwrap();
        let only_12 = vec![jobs.join("12")];
        assert!(leftovers(&only_12, &ours()).unwrap().is_empty());
        let dirs = job_dirs(&jobs).unwrap().dirs;
        assert_eq!(dirs.len(), 2);
        let found = leftovers(&dirs, &ours()).unwrap();
        assert_eq!(
            found.iter().map(Held::pid).collect::<Vec<_>>(),
            [i32::try_from(child.id()).unwrap()]
        );
        drop(found);
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", root.display().to_string())).unwrap();
        let said = clear(&cfg, false, &ours()).unwrap();
        assert!(said.contains("stopped 1 process"), "{said}");
        assert!(said.contains("removed 2 of 2 job dir(s)"), "{said}");
        child.wait().unwrap();
        assert!(shell.try_wait().unwrap().is_none());
        shell.kill().unwrap();
        shell.wait().unwrap();
        let mut left: Vec<_> = std::fs::read_dir(&jobs)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, [".net"]);
        // Its tap's lock is given back; another job's is not touched.
        let locks: Vec<_> = std::fs::read_dir(jobs.join(".net"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(locks, ["vk4.lock"]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_is_not_a_job_dir_is_removed_as_itself_and_never_followed() {
        let root = std::env::temp_dir().join(format!("vk-node-reset-odd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let jobs = root.join("state").join("jobs");
        std::fs::create_dir_all(jobs.join(".net")).unwrap();
        // A symlink to a dir outside, holding a lease whose lock names the link.
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("net.lease"), "vk5\n").unwrap();
        std::fs::write(jobs.join(".net").join("vk5.lock"), "link").unwrap();
        std::os::unix::fs::symlink(&outside, jobs.join("link")).unwrap();
        std::fs::write(jobs.join("stray"), "").unwrap();
        // A lease naming a path out of the locks dir.
        std::fs::create_dir_all(jobs.join("55")).unwrap();
        std::fs::write(jobs.join("55").join("net.lease"), "../../escape\n").unwrap();
        std::fs::write(root.join("state").join("escape.lock"), "55").unwrap();
        let cfg: Config = toml::from_str(&format!(
            "state_dir = {:?}\n",
            root.join("state").display().to_string()
        ))
        .unwrap();
        let said = clear(&cfg, false, &ours()).unwrap();
        assert!(
            said.contains("removed 1 of 1 job dir(s) and 2 other entries"),
            "{said}"
        );
        let mut left: Vec<_> = std::fs::read_dir(&jobs)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, [".net"]);
        assert!(root.join("state").join("escape.lock").exists());
        assert!(outside.join("net.lease").exists());
        assert!(jobs.join(".net").join("vk5.lock").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A dead build's staging dir is cleared without `images`; one a build still claims stays.
    #[test]
    fn dead_staging_dirs_are_cleared() {
        let root = std::env::temp_dir().join(format!("vk-node-reset-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let aged = |path: &Path| {
            let then = std::time::SystemTime::now() - Duration::from_secs(3600);
            std::fs::File::open(path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(then))
                .unwrap();
        };
        let dead = state.join("build").join("fp.tmp");
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::write(dead.join("runner.qcow2"), "x").unwrap();
        aged(&dead.join("runner.qcow2"));
        aged(&dead);
        let live = state.join("docker").join("img").join("digest.tmp");
        let claim = crate::image::TmpGuard::create(&live).unwrap();
        aged(&live);
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", state.display().to_string())).unwrap();
        clear(&cfg, false, &ours()).unwrap();
        assert!(!dead.exists());
        assert!(live.exists());
        drop(claim);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// With `images`, an idle materialized image is evicted and one in use kept.
    #[test]
    fn images_are_evicted_only_when_asked_and_only_when_idle() {
        let root = std::env::temp_dir().join(format!("vk-node-reset-img-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let base = |fp: &str| {
            let dir = state.join("build").join(fp);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("runner.ext4"), "").unwrap();
            crate::image::mark_used(&dir);
            dir
        };
        let idle = base("idle");
        let busy = base("busy");
        let _use = crate::image::acquire_use_lock_for(&state, &busy.join("runner.ext4"))
            .unwrap()
            .unwrap();
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", state.display().to_string())).unwrap();
        clear(&cfg, false, &ours()).unwrap();
        assert!(idle.exists());
        clear(&cfg, true, &ours()).unwrap();
        assert!(!idle.exists());
        assert!(busy.join("runner.ext4").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A release removed since the reset listed them, or before, still names the processes
    /// running it; a releases dir that is not there is none, one that cannot be listed fails.
    #[test]
    fn a_release_gone_from_its_place_still_covers_its_processes() {
        let root = std::env::temp_dir().join(format!("vk-node-reset-rel-{}", std::process::id()));
        let releases = root.join("releases");
        std::fs::create_dir_all(&releases).unwrap();
        let release = releases.join("0123abcd");
        std::fs::copy(std::env::current_exe().unwrap(), &release).unwrap();
        // A child another test forks while the copy is open for writing holds it so for a
        // moment, and executing it fails with ETXTBSY meanwhile.
        let mut tries = 0;
        let mut child = loop {
            match std::process::Command::new(&release)
                .args(["--ignored", "--exact", "node::reset::tests::stand_in"])
                .stdout(std::process::Stdio::null())
                .spawn()
            {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                spawned => break spawned.unwrap(),
            }
        };
        let pid = i32::try_from(child.id()).unwrap();
        std::fs::remove_file(&release).unwrap();
        let ours = Binaries::of_files(None, &releases).unwrap();
        assert!(
            ours.cover(pid).unwrap(),
            "a pruned release is not one of ours"
        );
        // The installed binary replaced: matched by the path it was run from.
        let installed = root.join("vk-installed");
        let ours = Binaries::of_files(Some(installed.clone()), &root.join("none")).unwrap();
        assert_eq!(ours.paths, [installed]);
        assert!(!ours.cover(pid).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        // SAFETY: `geteuid` cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(Binaries::of_files(None, &releases).is_err());
            std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An exited process still held is not a leftover: its pid may name another by now.
    #[test]
    fn a_process_gone_once_looked_at_is_not_held() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let held = Held::open(pid).unwrap().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(held.gone(Duration::ZERO));
        // Signalling what has gone is harmless.
        assert!(!held.signal(libc::SIGTERM).unwrap());
    }

    /// Only a process that has gone may go unread; any other failure to read its `/proc`
    /// entry stops the reset.
    #[test]
    fn a_proc_entry_that_cannot_be_read_is_an_error_unless_its_process_is_gone() {
        let err = |errno| std::io::Result::<()>::Err(std::io::Error::from_raw_os_error(errno));
        assert_eq!(unless_gone(err(libc::ENOENT)).unwrap(), None);
        assert_eq!(unless_gone(err(libc::ESRCH)).unwrap(), None);
        assert!(unless_gone(err(libc::EACCES)).is_err());
        assert!(unless_gone(err(libc::EIO)).is_err());
        assert_eq!(unless_gone(Ok(7)).unwrap(), Some(7));
        // A pid with no process is not one to stop, and no error.
        // SAFETY: `geteuid` cannot fail.
        let uid = unsafe { libc::geteuid() };
        let dirs = [PathBuf::from("/nonexistent/jobs/1")];
        assert!(!job_process(i32::MAX, uid, &dirs, &ours()).unwrap());
        assert!(!ours().cover(i32::MAX).unwrap());
        // This process names no job dir; its binary is among `ours`.
        let me = i32::try_from(std::process::id()).unwrap();
        assert!(!job_process(me, uid, &dirs, &ours()).unwrap());
        assert!(ours().cover(me).unwrap());
    }
}
