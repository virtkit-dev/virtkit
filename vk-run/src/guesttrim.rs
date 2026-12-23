//! Idle page-cache trimming in a guest that boots its own system (a UEFI bundle's Linux).
//!
//! Such a guest has a balloon when its bundle asks for one, so the pages it frees go back to
//! the host, but nothing in it frees the file cache it stopped using (see
//! `vk_core::reclaim`). vk's microVMs run `vk-agent reclaim` for that, forked by their init.
//! Here the host brings the same program in through the guest's qemu-ga: it writes vk-agent
//! to a tmpfs of the guest (`guest-file-write`) and starts `vk-agent reclaim --exclusive`
//! there (`guest-exec`), then looks every [`POLL`] whether it still runs, and starts it again
//! in a guest that rebooted (a new boot ID) or whose agent lost it.
//!
//! Each look is a connection of its own: the relay shares the agent among its clients one
//! request at a time, and a connection starts with a resynchronization. Nothing here is
//! fatal: a guest without qemu-ga, or whose agent refuses a command, keeps its file cache and
//! the run says so once.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

use crate::qga::{AgentError, Client};

/// Where vk-agent goes in the guest, in the order tried: tmpfs mounts of most systems, which
/// a reboot empties. One mounted `noexec`, or missing, leaves the next.
const DIRS: [&str; 3] = ["/run", "/tmp", "/dev/shm"];

/// How often a guest is looked at once its agent has answered.
const POLL: Duration = Duration::from_secs(60);

/// How often a guest whose agent has not answered yet is tried.
const BOOT_POLL: Duration = Duration::from_secs(5);

/// A guest whose agent has not answered after this long is said to have none.
const AGENT_GRACE: Duration = Duration::from_secs(10 * 60);

/// How long a started trimmer is watched: one that exits within it did not start.
const SETTLE: Duration = if cfg!(test) {
    Duration::from_millis(60)
} else {
    Duration::from_secs(2)
};

const STATUS_POLL: Duration = Duration::from_millis(20);

/// The qemu-ga commands the injection needs.
const COMMANDS: [&str; 6] = [
    "guest-exec",
    "guest-exec-status",
    "guest-file-open",
    "guest-file-read",
    "guest-file-write",
    "guest-file-close",
];

/// The guest file a boot's ID is read from.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The vk-agent to bring into a guest.
pub struct Agent {
    bytes: Cow<'static, [u8]>,
}

impl Agent {
    /// This vk's agent: `explicit` (`--agent`), else the embedded one, else the installed one.
    pub fn load(explicit: Option<&Path>) -> Result<Agent> {
        let read = |path: &Path| {
            std::fs::read(path).with_context(|| format!("reading {}", path.display()))
        };
        let asset = crate::embed::Asset::Agent;
        let bytes = match explicit {
            Some(path) => Cow::Owned(read(path)?),
            None => match asset.embedded()? {
                Some(bytes) => Cow::Borrowed(bytes),
                None => Cow::Owned(read(Path::new(asset.default_path()))?),
            },
        };
        Ok(Agent::new(bytes))
    }

    fn new(bytes: Cow<'static, [u8]>) -> Agent {
        Agent { bytes }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The trimmer of one boot of the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Trimmer {
    /// Started by this run, as the qemu-ga process `pid`.
    Ours(i64),
    /// Another holds the guest's lock (a guest restored from a snapshot runs its own).
    Other,
    /// The guest refused it: not tried again until it reboots.
    Refused,
}

/// What a look at the guest did.
#[derive(Debug, PartialEq, Eq)]
enum Look {
    /// The trimmer started before still runs, or was refused for this boot.
    Unchanged,
    /// Started, from this guest path.
    Started(String),
    /// Another trimmer runs.
    Running,
    /// The guest refused, with why.
    Refused(String),
}

/// The guest said no (a qemu-ga error answer, a program that failed) rather than the
/// connection failing: trying again would get the same answer.
#[derive(Debug)]
struct Refusal(String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

fn refused(e: &anyhow::Error) -> bool {
    e.downcast_ref::<AgentError>().is_some() || e.downcast_ref::<Refusal>().is_some()
}

/// The trimmer's state across looks: the boot it was last started in, and how.
#[derive(Default)]
struct Watch {
    last: Option<(String, Trimmer)>,
}

impl Watch {
    /// Look at the guest behind `ga` and start `agent`'s trimmer with `spec` unless this
    /// boot has one. An error is a failed connection, to try again.
    fn look(&mut self, ga: &mut Client, agent: &Agent, spec: &str) -> Result<Look> {
        let boot = match boot_id(ga) {
            Ok(boot) => boot,
            Err(e) if refused(&e) => {
                // No boot ID to tell reboots by: one refusal for the run.
                let first = self.last.is_none();
                self.last = Some((String::new(), Trimmer::Refused));
                return Ok(match first {
                    true => Look::Refused(format!("{e:#}")),
                    false => Look::Unchanged,
                });
            }
            Err(e) => return Err(e),
        };
        let start = match &self.last {
            Some((last, trimmer)) if *last == boot => match trimmer {
                Trimmer::Ours(pid) => exited(ga, *pid)?,
                // Cheap to ask again: a second trimmer exits at once.
                Trimmer::Other => true,
                Trimmer::Refused => false,
            },
            _ => true,
        };
        if !start {
            return Ok(Look::Unchanged);
        }
        let (trimmer, look) = match start_trimmer(ga, agent, spec) {
            Ok((Trimmer::Other, _)) => (Trimmer::Other, Look::Running),
            Ok((trimmer, path)) => (trimmer, Look::Started(path)),
            Err(e) if refused(&e) => (Trimmer::Refused, Look::Refused(format!("{e:#}"))),
            Err(e) => return Err(e),
        };
        self.last = Some((boot, trimmer));
        Ok(look)
    }
}

/// The guest's boot ID.
fn boot_id(ga: &mut Client) -> Result<String> {
    let handle = ga
        .file_open(BOOT_ID, "rb")
        .with_context(|| format!("opening {BOOT_ID} in the guest"))?;
    let read = ga.file_read(handle, 64);
    ga.file_close(handle)?;
    let id = String::from_utf8(read?.0)
        .context("reading the boot ID")?
        .trim()
        .to_string();
    if id.is_empty() {
        return Err(Refusal(format!("the guest's {BOOT_ID} is empty")).into());
    }
    Ok(id)
}

/// Whether the qemu-ga process `pid` is gone: it exited, or the agent no longer knows it
/// (the agent was restarted, which ends what it started).
fn exited(ga: &mut Client, pid: i64) -> Result<bool> {
    match ga.exec_status(pid) {
        Ok(status) => Ok(status.exited),
        Err(e) if refused(&e) => Ok(true),
        Err(e) => Err(e),
    }
}

/// Keep one executable per boot, including across restores by newer versions of vk.
/// Only use a private directory on tmpfs. A partial upload never becomes executable.
const PREPARE: &str = r#"
[ "$(stat -f -c %T "$1")" = tmpfs ] || exit 2
dir="$1/vk-reclaim"
mkdir -m 700 "$dir" 2>/dev/null || {
    [ ! -L "$dir" ] && [ -d "$dir" ] && [ "$(stat -c %u:%a "$dir")" = 0:700 ] || exit 2
}
[ -x "$dir/agent" ]
"#;

/// Refuse an agent that says it has one of [`COMMANDS`] disabled, before anything is written.
/// An agent that does not answer `guest-info` is tried anyway.
fn check_commands(ga: &mut Client) -> Result<()> {
    let info = match ga.call("guest-info", None, crate::qga::DEFAULT_TIMEOUT) {
        Ok(info) => info,
        Err(e) if refused(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let Some(supported) = info["supported_commands"].as_array() else {
        return Ok(());
    };
    let missing: Vec<&str> = COMMANDS
        .into_iter()
        .filter(|command| {
            !supported
                .iter()
                .any(|c| c["name"] == *command && c["enabled"] != false)
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(Refusal(format!("the guest's qemu-ga has no {}", missing.join(", "))).into())
}

/// Start `agent`'s trimmer in the guest from the first of [`DIRS`] that takes it; returns
/// it with the guest path it runs from.
fn start_trimmer(ga: &mut Client, agent: &Agent, spec: &str) -> Result<(Trimmer, String)> {
    check_commands(ga)?;
    let mut refusals = Vec::new();
    // A snapshot may already have a trimmer in a fallback directory, even if
    // the preferred directory is now writable. Try existing executables first.
    let mut existing = Vec::new();
    let mut fresh = Vec::new();
    for dir in DIRS {
        let path = format!("{dir}/vk-reclaim/agent");
        match crate::winexec::run_program(ga, "sh", &["-c", PREPARE, "vk", dir])? {
            0 => existing.push((path, false)),
            1 => fresh.push((path, true)),
            _ => refusals.push(format!("no private tmpfs directory under {dir}")),
        }
    }
    for (path, upload) in existing.into_iter().chain(fresh) {
        match start_from(ga, agent, upload, &path, spec) {
            Ok(Some(trimmer)) => return Ok((trimmer, path)),
            // It ran and failed: another directory changes nothing.
            Ok(None) => return Err(Refusal(why_it_fails(ga, &path, spec)).into()),
            Err(e) if refused(&e) => refusals.push(format!("{e:#}")),
            Err(e) => return Err(e),
        }
    }
    Err(Refusal(refusals.join("; ")).into())
}

/// Reuse the executable that holds the lock in a restored VM. Publish a new
/// one only after the entire upload succeeds, so a reconnect can retry it.
fn start_from(
    ga: &mut Client,
    agent: &Agent,
    upload: bool,
    path: &str,
    spec: &str,
) -> Result<Option<Trimmer>> {
    if upload {
        let tmp = format!("{path}.new");
        crate::winexec::put(ga, &tmp, &agent.bytes)?;
        let publish = r#"chmod 0700 "$1" && mv -f "$1" "$2""#;
        if crate::winexec::run_program(ga, "sh", &["-c", publish, "vk", &tmp, path])? != 0 {
            return Err(Refusal(format!("cannot install {path}")).into());
        }
    }
    let pid = ga
        .exec(path, &trimmer_args(spec), false)
        .with_context(|| format!("starting {path} in the guest"))?;
    let deadline = Instant::now() + SETTLE;
    loop {
        let status = ga.exec_status(pid)?;
        match (status.exited, status.exitcode) {
            // The lock is held (`vk-agent reclaim --exclusive`).
            (true, Some(0)) => return Ok(Some(Trimmer::Other)),
            (true, _) => return Ok(None),
            (false, _) if Instant::now() >= deadline => return Ok(Some(Trimmer::Ours(pid))),
            (false, _) => std::thread::sleep(STATUS_POLL),
        }
    }
}

/// `vk-agent reclaim`'s arguments in a guest with a system of its own: the only trimmer of
/// the guest, and its debugfs mount kept to itself.
fn trimmer_args(spec: &str) -> Vec<String> {
    ["reclaim", "--exclusive", "--private-mounts", spec]
        .map(str::to_string)
        .to_vec()
}

/// Why the trimmer at the guest's `path` exits: it is run once more for what it says.
fn why_it_fails(ga: &mut Client, path: &str, spec: &str) -> String {
    let said = || -> Result<(Option<i32>, String)> {
        let pid = ga.exec(path, &trimmer_args(spec), true)?;
        let deadline = Instant::now() + SETTLE;
        loop {
            let status = ga.exec_status(pid)?;
            if status.exited {
                let stderr = status.err_data.as_deref().unwrap_or("");
                let stderr = crate::sshagent::b64_decode(stderr).unwrap_or_default();
                let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
                return Ok((status.exitcode, stderr));
            }
            if Instant::now() >= deadline {
                return Err(anyhow!("it now runs"));
            }
            std::thread::sleep(STATUS_POLL);
        }
    }();
    match said {
        Ok((code, stderr)) if !stderr.is_empty() => {
            format!("{path} exited {}: {stderr}", code.unwrap_or(-1))
        }
        _ => format!("{path} exits at once"),
    }
}

/// What `vk-agent reclaim` takes to trim a guest of `mem` under `policy`; `None` for `off`.
pub fn spec(policy: vk_core::reclaim::Policy, mem: &str) -> Option<String> {
    let mem_mib = crate::vmm::parse_mem_mib(mem).unwrap_or(0);
    vk_core::reclaim::request_value(policy, mem_mib)
}

/// Keep a trimmer running in the guest `label`, whose qemu-ga is behind `socket` and whose
/// VMM is the process `vmm`, on a separate thread that ends with the VMM. `agent` is the
/// run's `--agent`.
pub fn trim_when_up(
    label: String,
    socket: PathBuf,
    spec: String,
    agent: Option<PathBuf>,
    vmm: u32,
) {
    if let Err(e) = std::thread::Builder::new()
        .name("vk-guest-trim".into())
        .spawn(move || {
            watch(&label, &socket, &spec, agent.as_deref(), &mut || {
                crate::spawn::pid_alive(vmm)
            })
        })
    {
        eprintln!("virtkit: starting the guest cache trimmer: {e}");
    }
}

fn watch(
    label: &str,
    socket: &Path,
    spec: &str,
    explicit: Option<&Path>,
    running: &mut dyn FnMut() -> bool,
) {
    let started = Instant::now();
    let mut agent = None;
    let mut watch = Watch::default();
    // Whether the guest's agent has answered, and that it is not Windows's.
    let mut linux = false;
    let mut said_absent = false;
    let mut said_refused = false;
    while running() {
        let pause = if linux { POLL } else { BOOT_POLL };
        let Ok(mut ga) = Client::connect(socket, Duration::from_secs(10)) else {
            if !linux && !said_absent && started.elapsed() > AGENT_GRACE {
                said_absent = true;
                eprintln!(
                    "virtkit: {label}: no qemu-ga answers in the guest, so its idle file \
                     cache is not trimmed (the memory it frees still returns to the host)"
                );
            }
            sleep_while(pause, running);
            continue;
        };
        if !linux {
            match ga.call("guest-get-osinfo", None, Duration::from_secs(10)) {
                // Windows keeps its own cache, and has no balloon driver to give it back by.
                Ok(info) if crate::qga::osinfo_is_windows(&info) => return,
                Ok(_) => linux = true,
                Err(e) if refused(&e) => linux = true,
                Err(_) => {
                    sleep_while(pause, running);
                    continue;
                }
            }
        }
        if agent.is_none() {
            match Agent::load(explicit) {
                Ok(loaded) => agent = Some(loaded),
                Err(e) => {
                    eprintln!(
                        "virtkit: {label}: the guest's idle file cache is not trimmed: {e:#}"
                    );
                    return;
                }
            }
        }
        let Some(agent) = &agent else { return };
        match watch.look(&mut ga, agent, spec) {
            Ok(Look::Started(path)) => crate::quiet::note!(
                "virtkit: {label}: trimming the guest's idle file cache ({path})"
            ),
            Ok(Look::Refused(why)) if !said_refused => {
                said_refused = true;
                eprintln!(
                    "virtkit: {label}: the guest's idle file cache is not trimmed (the \
                     memory it frees still returns to the host): {why}"
                );
            }
            // A failed connection is tried again at the next look.
            Ok(Look::Refused(_) | Look::Unchanged | Look::Running) | Err(_) => {}
        }
        drop(ga);
        sleep_while(POLL, running);
    }
}

/// Sleep `total`, less when `running` says the guest is gone.
fn sleep_while(total: Duration, running: &mut dyn FnMut() -> bool) {
    let deadline = Instant::now() + total;
    while running() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(Duration::from_secs(5)));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::qga::testutil::{client, synced};

    /// A Linux guest behind a fake qemu-ga.
    #[derive(Default)]
    struct Guest {
        boot: String,
        files: HashMap<String, Vec<u8>>,
        /// open handles: path, position
        open: HashMap<i64, (String, usize)>,
        next: i64,
        /// started programs: path, arguments, and the exit code of one that exited
        procs: HashMap<i64, (String, Vec<String>, Option<i32>)>,
        /// executable files (`chmod` ran on them)
        executable: Vec<String>,
        /// directories that take no file, and those mounted `noexec`
        readonly: Vec<&'static str>,
        noexec: Vec<&'static str>,
        /// a trimmer holds the lock
        locked: bool,
        /// the trimmer fails to start, saying this
        broken: Option<&'static str>,
        /// commands the agent has disabled
        disabled: Vec<&'static str>,
        /// every `guest-file-write`'s size
        writes: Vec<usize>,
    }

    const ERROR: &[u8] = b"{\"error\": {\"class\": \"GenericError\", \"desc\": \"refused\"}}\n";

    impl Guest {
        fn respond(&mut self, request: &serde_json::Value) -> Vec<u8> {
            let args = &request["arguments"];
            let command = request["execute"].as_str().unwrap_or("");
            if self.disabled.contains(&command) {
                return ERROR.to_vec();
            }
            let reply = match command {
                "guest-sync-delimited" => return synced(request),
                "guest-info" => serde_json::json!({ "supported_commands": COMMANDS
                    .iter()
                    .map(|c| serde_json::json!({ "name": c, "enabled": !self.disabled.contains(c) }))
                    .collect::<Vec<_>>() }),
                "guest-file-open" => {
                    let path = args["path"].as_str().unwrap().to_string();
                    let write = args["mode"] == "wb";
                    let dir = path.rsplit_once('/').unwrap().0;
                    let known = path == BOOT_ID || self.files.contains_key(&path);
                    if (write && self.readonly.contains(&dir)) || (!write && !known) {
                        return ERROR.to_vec();
                    }
                    if write {
                        self.files.insert(path.clone(), Vec::new());
                        self.executable.retain(|p| *p != path);
                    }
                    self.next += 1;
                    self.open.insert(self.next, (path, 0));
                    serde_json::json!(self.next)
                }
                "guest-file-seek" => {
                    let (path, at) = self
                        .open
                        .get_mut(&args["handle"].as_i64().unwrap())
                        .unwrap();
                    assert_eq!(args["whence"], "end");
                    *at = self.files[path.as_str()].len();
                    serde_json::json!({ "position": *at, "eof": true })
                }
                "guest-file-read" => {
                    let (path, _) = &self.open[&args["handle"].as_i64().unwrap()];
                    assert_eq!(path, BOOT_ID);
                    let body = format!("{}\n", self.boot);
                    let b64 = crate::sshagent::b64_encode(body.as_bytes());
                    serde_json::json!({ "count": body.len(), "buf-b64": b64, "eof": true })
                }
                "guest-file-write" => {
                    let (path, _) = &self.open[&args["handle"].as_i64().unwrap()];
                    let bytes =
                        crate::sshagent::b64_decode(args["buf-b64"].as_str().unwrap()).unwrap();
                    self.writes.push(bytes.len());
                    self.files.get_mut(path.as_str()).unwrap().extend(&bytes);
                    serde_json::json!({ "count": bytes.len(), "eof": false })
                }
                "guest-file-close" => {
                    self.open.remove(&args["handle"].as_i64().unwrap()).unwrap();
                    serde_json::json!({})
                }
                "guest-exec" => {
                    let path = args["path"].as_str().unwrap().to_string();
                    let words: Vec<String> = args["arg"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|a| a.as_str().unwrap().to_string())
                        .collect();
                    let code = if path == "sh" && words[1] == PREPARE {
                        let dir = words[3].as_str();
                        let executable = format!("{dir}/vk-reclaim/agent");
                        Some(
                            if self.readonly.contains(&dir) || self.noexec.contains(&dir) {
                                2
                            } else {
                                i32::from(!self.executable.contains(&executable))
                            },
                        )
                    } else if path == "sh" {
                        let bytes = self.files.remove(&words[3]).unwrap();
                        self.files.insert(words[4].clone(), bytes);
                        self.executable.push(words[4].clone());
                        Some(0)
                    } else {
                        let dir = path.rsplit_once('/').unwrap().0;
                        if !self.executable.contains(&path) || self.noexec.contains(&dir) {
                            return ERROR.to_vec();
                        }
                        if self.broken.is_some() {
                            Some(1)
                        } else if self.locked {
                            Some(0)
                        } else {
                            self.locked = true;
                            None
                        }
                    };
                    self.next += 1;
                    self.procs.insert(self.next, (path, words, code));
                    serde_json::json!({ "pid": self.next })
                }
                "guest-exec-status" => match self.procs.get(&args["pid"].as_i64().unwrap()) {
                    Some((_, _, None)) => serde_json::json!({ "exited": false }),
                    Some((_, _, Some(code))) => serde_json::json!({
                        "exited": true,
                        "exitcode": code,
                        "err-data": crate::sshagent::b64_encode(
                            self.broken.unwrap_or("").as_bytes()
                        ),
                    }),
                    None => return ERROR.to_vec(),
                },
                other => panic!("unexpected {other}"),
            };
            format!("{}\n", serde_json::json!({ "return": reply })).into_bytes()
        }

        /// The trimmers started, as (path, arguments).
        fn trimmers(&self) -> Vec<(String, Vec<String>)> {
            let mut started: Vec<_> = self
                .procs
                .iter()
                .filter(|(_, (path, _, _))| path != "sh")
                .map(|(pid, (path, args, _))| (*pid, path.clone(), args.clone()))
                .collect();
            started.sort();
            started.into_iter().map(|(_, p, a)| (p, a)).collect()
        }
    }

    fn guest(setup: impl FnOnce(&mut Guest)) -> (Arc<Mutex<Guest>>, Client) {
        let mut guest = Guest {
            boot: "boot-1".into(),
            ..Guest::default()
        };
        setup(&mut guest);
        let guest = Arc::new(Mutex::new(guest));
        let served = guest.clone();
        let ga = client(move |request| served.lock().unwrap().respond(request));
        (guest, ga)
    }

    /// An agent of three chunks.
    fn agent() -> Agent {
        Agent::new(Cow::Owned(vec![7u8; 2 * 48 * 1024 + 5]))
    }

    #[test]
    fn the_agent_is_written_in_chunks_and_started_as_the_only_trimmer() {
        let (guest, mut ga) = guest(|_| {});
        let agent = agent();
        let mut watch = Watch::default();
        let path = "/run/vk-reclaim/agent".to_string();
        assert_eq!(
            watch.look(&mut ga, &agent, "auto:256").unwrap(),
            Look::Started(path.clone())
        );
        let guest = guest.lock().unwrap();
        assert_eq!(guest.writes, [48 * 1024, 48 * 1024, 5]);
        assert_eq!(guest.files[&path], agent.bytes.as_ref());
        assert_eq!(guest.executable, std::slice::from_ref(&path));
        let args = ["reclaim", "--exclusive", "--private-mounts", "auto:256"].map(String::from);
        assert_eq!(guest.trimmers(), [(path, args.to_vec())]);
        assert!(guest.open.is_empty(), "every handle is closed");
    }

    #[test]
    fn a_running_trimmer_is_left_alone_and_a_reboot_gets_a_new_one() {
        let (guest, mut ga) = guest(|_| {});
        let agent = agent();
        let mut watch = Watch::default();
        let started = Look::Started("/run/vk-reclaim/agent".to_string());
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), started);
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), Look::Unchanged);
        assert_eq!(guest.lock().unwrap().trimmers().len(), 1);
        // A reboot: a new boot ID, an empty tmpfs, no process.
        {
            let mut guest = guest.lock().unwrap();
            guest.boot = "boot-2".into();
            guest.files.clear();
            guest.executable.clear();
            guest.procs.clear();
            guest.locked = false;
            guest.writes.clear();
        }
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), started);
        assert_eq!(guest.lock().unwrap().writes.len(), 3);
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), Look::Unchanged);
    }

    #[test]
    fn a_trimmer_its_agent_lost_is_started_again_from_the_file_already_there() {
        let (guest, mut ga) = guest(|_| {});
        let agent = agent();
        let mut watch = Watch::default();
        watch.look(&mut ga, &agent, "64").unwrap();
        // qemu-ga restarted: it knows no process, and what it started is gone.
        {
            let mut guest = guest.lock().unwrap();
            guest.procs.clear();
            guest.locked = false;
            guest.writes.clear();
        }
        assert!(matches!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Started(_)
        ));
        let guest = guest.lock().unwrap();
        assert!(guest.writes.is_empty(), "the file is not written again");
        assert_eq!(guest.trimmers().len(), 1);
    }

    #[test]
    fn a_guest_that_runs_a_trimmer_gets_no_second_one() {
        let (guest, mut ga) = guest(|guest| guest.locked = true);
        let agent = agent();
        let mut watch = Watch::default();
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), Look::Running);
        assert_eq!(watch.last, Some(("boot-1".into(), Trimmer::Other)));
        // A newer host restores the same executable, whose inode carries the lock.
        let newer = Agent::new(Cow::Owned(vec![42; 33]));
        guest.lock().unwrap().writes.clear();
        let mut watch = Watch::default();
        assert_eq!(watch.look(&mut ga, &newer, "64").unwrap(), Look::Running);
        assert!(guest.lock().unwrap().writes.is_empty());
        // Asked again at each look, in case the other ended.
        guest.lock().unwrap().locked = false;
        assert!(matches!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Started(_)
        ));
    }

    #[test]
    fn a_directory_that_refuses_the_agent_leaves_the_next() {
        let (guest, mut ga) = guest(|guest| {
            guest.readonly = vec!["/run"];
            guest.noexec = vec!["/tmp"];
        });
        let agent = agent();
        let mut watch = Watch::default();
        assert_eq!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Started("/dev/shm/vk-reclaim/agent".to_string())
        );
        guest.lock().unwrap().readonly.clear();
        let mut restored = Watch::default();
        assert_eq!(restored.look(&mut ga, &agent, "64").unwrap(), Look::Running);
        let guest = guest.lock().unwrap();
        assert_eq!(guest.trimmers().len(), 2);
        assert!(
            guest
                .trimmers()
                .iter()
                .all(|(path, _)| path.starts_with("/dev/shm/"))
        );
        // What /tmp would not run does not stay there.
        assert!(!guest.files.keys().any(|path| path.starts_with("/tmp/")));
    }

    #[test]
    fn a_refusal_is_said_once_per_boot() {
        let (guest, mut ga) = guest(|guest| guest.disabled = vec!["guest-exec"]);
        let agent = agent();
        let mut watch = Watch::default();
        let Look::Refused(why) = watch.look(&mut ga, &agent, "64").unwrap() else {
            panic!("not refused");
        };
        assert_eq!(why, "the guest's qemu-ga has no guest-exec");
        assert!(
            guest.lock().unwrap().writes.is_empty(),
            "nothing is written"
        );
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), Look::Unchanged);
        guest.lock().unwrap().boot = "boot-2".into();
        assert!(matches!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Refused(_)
        ));
    }

    #[test]
    fn a_trimmer_that_fails_says_why_and_is_not_tried_elsewhere() {
        let (guest, mut ga) = guest(|guest| guest.broken = Some("vk-agent reclaim: no cgroup2\n"));
        let agent = agent();
        let mut watch = Watch::default();
        let path = "/run/vk-reclaim/agent".to_string();
        assert_eq!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Refused(format!("{path} exited 1: vk-agent reclaim: no cgroup2"))
        );
        let guest = guest.lock().unwrap();
        assert!(guest.trimmers().iter().all(|(p, _)| *p == path));
        assert_eq!(guest.writes.len(), 3);
    }

    #[test]
    fn a_guest_without_a_boot_id_is_refused_once() {
        let (_guest, mut ga) = guest(|guest| guest.disabled = vec!["guest-file-open"]);
        let agent = agent();
        let mut watch = Watch::default();
        assert!(matches!(
            watch.look(&mut ga, &agent, "64").unwrap(),
            Look::Refused(_)
        ));
        assert_eq!(watch.look(&mut ga, &agent, "64").unwrap(), Look::Unchanged);
    }

    #[test]
    fn a_lost_connection_is_an_error_to_try_again() {
        let mut ga = client(|request| match request["execute"].as_str() {
            Some("guest-sync-delimited") => synced(request),
            _ => crate::qga::testutil::HANG_UP.to_vec(),
        });
        let mut watch = Watch::default();
        assert!(watch.look(&mut ga, &agent(), "64").is_err());
        assert_eq!(watch.last, None);
    }

    #[test]
    fn the_spec_is_the_microvm_one() {
        use vk_core::reclaim::Policy;
        assert_eq!(spec(Policy::Auto, "4G").as_deref(), Some("auto:256"));
        assert_eq!(spec(Policy::Floor(1024), "4G").as_deref(), Some("1024"));
        assert_eq!(spec(Policy::Off, "4G"), None);
        let knob = vk_core::reclaim::cmdline_knob(Policy::Auto, 4096);
        assert!(knob.contains("=auto:256 "), "{knob}");
    }
}
