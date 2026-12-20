//! The VMs running on this host for its user, as `vk workloads` lists them and `vk node`
//! reports them: pinned `vk run`s and `vk dev` environments from the VM registry, CI jobs from
//! the executor's job dirs.
//!
//! Discovery checks registry entries against their state directory locks and prunes stale
//! entries. It reads the VM name index, running dev identities as `vk dev list` reads them,
//! live job supervisors and their `prepare` records, and admission ledger reservations. Name lookup
//! reads index symlinks and leaves stopped dev environments and their workspaces untouched,
//! so listing VMs does not keep an idle share mounted.
//!
//! What a VM holds on the host is its managing process's whole tree, counted proportionally
//! — the figure `vk list` and `vk dev list` show. Reading it walks every process's page
//! tables, so a [`Meter`] measures at its own cadence and repeats the last figures between.
//!
//! Compose services are not listed apart from the VM that runs them: whether a declared
//! service is up takes a question to its run's control socket, and what a running one holds
//! is already in its primary's process tree.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::Result;
use vk_hub_proto::{Workload, WorkloadKind, WorkloadList, bound_workloads};

use crate::config::Config;
use crate::devlist::Row;
use crate::jobctx::JobRecord;
use crate::vms::VmEntry;

/// How far after its registry entry was written a `vk run` may seem to have started, in
/// seconds, before its pid is taken as reused: the entry's time and the process's start are
/// read off two clocks, one of them in ticks.
const START_SLACK: u64 = 2;

/// A CI job whose supervisor is alive.
#[derive(Clone)]
struct Job {
    dir: PathBuf,
    supervisor: i32,
    /// When the supervisor started, in ticks since boot; `None` where it cannot be read.
    supervisor_start: Option<u64>,
    /// What `prepare` recorded of it; `None` for a job prepared by an older `vk`.
    record: Option<JobRecord>,
    /// When its supervisor started, from its pidfile.
    started_at: Option<u64>,
}

/// How far a look could read the CI jobs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Discovery {
    #[default]
    Complete,
    /// Not read: those last read whose supervisor still runs stand in for them.
    Stale,
    /// Never read yet.
    Unknown,
}

/// The process a workload's tree hangs from, and when it started in ticks since boot where
/// known: a pid another process took since is not the same root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Root {
    pub(crate) pid: i32,
    pub(crate) start: Option<u64>,
}

/// What the workloads are made from.
#[derive(Default)]
struct Sources {
    /// The live entries of the VM registry.
    vms: Vec<VmEntry>,
    /// Of those, the state dirs whose entry's pid now names a process started after the entry
    /// was written: the lock is still held — by a child that inherited it — but the pid is
    /// some other process's. By state dir, not pid: that pid may be another live entry's own.
    reused: HashSet<PathBuf>,
    /// The running dev environments, by state dir — the canonical path the registry records.
    dev: Vec<Row>,
    /// Of those, the state dirs with an SSH setup, which `vk dev ssh` and an editor reach the
    /// environment through.
    ssh: HashSet<PathBuf>,
    jobs: Vec<Job>,
    /// How far the CI jobs could be read.
    discovery: Discovery,
    /// Each granted reservation in the admission ledger, in MiB, by job ID.
    reserved_mib: HashMap<OsString, u64>,
    /// Indexed names of live VMs, keyed by recorded state directory.
    names: HashMap<PathBuf, String>,
}

impl Sources {
    /// Read VMs from `registry` or the user's registry. `reserved_mib` is [`Lister`]'s last
    /// admission ledger snapshot. Report errors reading jobs, the dev state base and the
    /// name index through their respective warning trackers. When the CI jobs cannot be
    /// read, those last read, `last`, whose supervisor still runs stand in for them.
    fn read(
        cfg: &Config,
        registry: Option<&Path>,
        reserved_mib: HashMap<OsString, u64>,
        last: &mut Option<Vec<Job>>,
        jobs_said: &mut Once,
        dev_said: &mut Once,
        names_said: &mut Once,
    ) -> Sources {
        let vms = match registry {
            Some(dir) => crate::vms::running_in(dir),
            None => crate::vms::running(),
        };
        // Only the user's registry shares the name index used by `vk list`.
        let named = match registry {
            Some(_) => Ok(Vec::new()),
            None => crate::names::Index::open().and_then(|idx| idx.try_all()),
        }
        .map_err(|e| format!("virtkit: cannot read the VM names: {e:#}"));
        names_said.say(named.as_ref().err().cloned());
        let named = named.unwrap_or_default();
        let names = vms
            .iter()
            .filter_map(|e| {
                Some((
                    e.state_dir.clone(),
                    crate::names::name_in(&named, &e.state_dir)?,
                ))
            })
            .collect();
        let dev =
            dev_rows(&vms).map_err(|e| format!("virtkit: cannot find the dev environments: {e:#}"));
        dev_said.say(dev.as_ref().err().cloned());
        let dev = dev.unwrap_or_default();
        let read = jobs(&cfg.state_dir().join("jobs"))
            .map_err(|e| format!("virtkit: cannot list the CI jobs: {e:#}"));
        jobs_said.say(read.as_ref().err().cloned());
        let (jobs, discovery) = match (read, last.as_ref()) {
            (Ok(read), _) => {
                *last = Some(read.clone());
                (read, Discovery::Complete)
            }
            (Err(_), Some(last)) => {
                let running = |j: &&Job| {
                    j.supervisor_start.is_some()
                        && crate::usage::proc_starttime(j.supervisor) == j.supervisor_start
                };
                (
                    last.iter().filter(running).cloned().collect(),
                    Discovery::Stale,
                )
            }
            (Err(_), None) => (Vec::new(), Discovery::Unknown),
        };
        Sources {
            ssh: dev
                .iter()
                .filter(|row| {
                    crate::sshclient::Managed::new(&row.dir).is_ok_and(|m| m.config().is_file())
                })
                .map(|row| row.dir.clone())
                .collect(),
            reused: vms
                .iter()
                .filter(|e| !started_by(e))
                .map(|e| e.state_dir.clone())
                .collect(),
            dev,
            jobs,
            discovery,
            reserved_mib,
            names,
            vms,
        }
    }
}

/// Whether `e`'s pid is still the process that recorded it. By the process's start in ticks
/// since boot where the entry has it, which no wall-clock step moves; for an entry from an
/// older `vk`, by the wall clock: a process that started after the entry was written cannot
/// be the `vk run` that wrote it.
fn started_by(e: &VmEntry) -> bool {
    let Ok(pid) = i32::try_from(e.pid) else {
        return false;
    };
    if let Some(ticks) = e.pid_start_ticks {
        return crate::usage::proc_starttime(pid) == Some(ticks);
    }
    let Some(age) = crate::usage::proc_age(pid) else {
        return false;
    };
    crate::vms::unix_now().saturating_sub(age.as_secs())
        <= e.created_secs.saturating_add(START_SLACK)
}

/// The running dev environments' rows, read from their own state dirs alone.
fn dev_rows(vms: &[VmEntry]) -> Result<Vec<Row>> {
    let base = crate::devstate::dev_state_base()?;
    let running: Vec<crate::devlist::Running> = vms
        .iter()
        .map(|e| crate::devlist::Running {
            state_dir: e.state_dir.clone(),
            // Measured by the [`Meter`], for every kind alike.
            mem_used: None,
            mem: e.mem.clone(),
            pid: Some(e.pid),
        })
        .collect();
    Ok(crate::devlist::running_rows(&base, &running))
}

/// The job dirs under `jobs_dir` with a live supervisor, each with when it started: read
/// between two checks that the pid is still the job's, so it is never another process's.
fn jobs(jobs_dir: &Path) -> Result<Vec<Job>> {
    let mut found = Vec::new();
    for (dir, supervisor) in crate::vm::live_job_supervisors(jobs_dir)? {
        let start = crate::usage::proc_starttime(supervisor);
        if crate::vm::live_supervisor_in(&dir)? == Some(supervisor)
            && crate::usage::proc_starttime(supervisor) == start
        {
            found.push((dir, supervisor, start));
        }
    }
    Ok(found
        .into_iter()
        .map(|(dir, supervisor, supervisor_start)| Job {
            supervisor_start,
            record: JobRecord::read(&dir),
            started_at: std::fs::metadata(crate::jobctx::JobCtx::supervisor_pidfile_in(&dir))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
            supervisor,
            dir,
        })
        .collect())
}

/// The workloads `sources` describe, each with the process whose tree it holds. Pure.
fn workloads(sources: &Sources) -> Vec<(Workload, Option<Root>)> {
    let text = |p: &Path| p.display().to_string();
    let mut out: Vec<(Workload, Option<Root>)> = Vec::new();
    for e in &sources.vms {
        let dev = sources.dev.iter().find(|row| row.dir == e.state_dir);
        // A reused pid is some other process's: neither named nor measured.
        let pid = (!sources.reused.contains(&e.state_dir)).then_some(e.pid);
        let workload = Workload {
            id: crate::vms::slug(&e.state_dir),
            kind: match dev {
                Some(_) => WorkloadKind::Dev,
                None => WorkloadKind::Run,
            },
            state_dir: text(&e.state_dir),
            label: Some(e.label.clone()).filter(|l| !l.is_empty()),
            project: None,
            job_name: None,
            job_id: None,
            workspace: match dev {
                Some(row) => row.workspace.as_deref().map(text),
                None => e.project_dir.as_deref().map(text),
            },
            environment: dev.and_then(|row| row.environment.clone()),
            pid,
            cpus: e.cpus,
            mem_reserved_mib: e.mem.as_deref().and_then(crate::run::parse_mem_mib),
            started_at: Some(e.created_secs),
            ssh_alias: dev
                .filter(|row| sources.ssh.contains(&row.dir))
                .map(|row| crate::devstate::alias_for(&row.dir)),
            guest_workspace: dev.and_then(|row| row.workspace_folder.clone()),
            job_url: None,
            name: sources.names.get(&e.state_dir).cloned(),
        };
        let root = pid.and_then(|p| i32::try_from(p).ok()).map(|pid| Root {
            pid,
            start: e.pid_start_ticks,
        });
        out.push((workload, root));
    }
    for j in &sources.jobs {
        let record = j.record.as_ref();
        let name = j.dir.file_name().unwrap_or_default();
        let workload = Workload {
            id: crate::vms::slug(&j.dir),
            kind: WorkloadKind::CiJob,
            state_dir: text(&j.dir),
            label: record.and_then(|r| r.image.clone()),
            project: record.and_then(|r| r.project.clone()),
            job_name: record.and_then(|r| r.job_name.clone()),
            job_id: Some(match record {
                Some(r) => r.job_id.clone(),
                None => name.to_string_lossy().into_owned(),
            }),
            workspace: None,
            environment: None,
            pid: u32::try_from(j.supervisor).ok(),
            cpus: record.map(|r| r.cpus),
            // The reservation where admission holds one, else the size the job boots at.
            mem_reserved_mib: sources
                .reserved_mib
                .get(name)
                .copied()
                .or_else(|| record.and_then(|r| crate::run::parse_mem_mib(&r.mem))),
            started_at: j.started_at,
            ssh_alias: None,
            guest_workspace: None,
            job_url: record.and_then(|r| r.job_url.clone()),
            name: None,
        };
        let root = Root {
            pid: j.supervisor,
            start: j.supervisor_start,
        };
        out.push((workload, Some(root)));
    }
    out
}

/// The share of a workload's last figure a new measurement must move by to replace it.
const SETTLE: u64 = 16;

/// What each workload holds on the host, measured every `every` and when a workload first
/// appears or its root changes, and repeated from the last measurement in between — or past
/// it, while a new measurement stays within a sixteenth of it.
struct Meter {
    every: Duration,
    at: Option<Instant>,
    /// The last figure of each workload, by ID, with the root it was measured from.
    mem: BTreeMap<String, (Root, u64)>,
}

/// What a [`Meter`] gives for one look.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Readings {
    /// Each workload's figure, by ID.
    pub(crate) figures: BTreeMap<String, u64>,
    /// What this look measured, as measured, by ID: empty when no measurement was due.
    pub(crate) measured: BTreeMap<String, u64>,
}

impl Meter {
    fn new(every: Duration) -> Self {
        Meter {
            every,
            at: None,
            mem: BTreeMap::new(),
        }
    }

    /// The figures for `found` at `now`, taking each from `measure` — given the root a
    /// workload's tree hangs from — when one is due.
    fn readings(
        &mut self,
        found: &[(Workload, Option<Root>)],
        now: Instant,
        mut measure: impl FnMut(Root) -> Option<u64>,
    ) -> Readings {
        let due = self
            .at
            .is_none_or(|at| now.saturating_duration_since(at) >= self.every);
        let mut next = BTreeMap::new();
        let mut measured = BTreeMap::new();
        for (w, root) in found {
            // No process to hold anything — one found reused, say: no figure, due or not.
            let Some(root) = *root else {
                continue;
            };
            // A figure of another root is another VM's: a job dir taken by the next job.
            let known = (self.mem.get(&w.id))
                .filter(|(r, _)| *r == root)
                .map(|(_, v)| *v);
            let value = match known {
                Some(known) if !due => Some(known),
                _ => measure(root).map(|v| {
                    measured.insert(w.id.clone(), v);
                    match known {
                        // Keep the figure shown steady across small changes.
                        Some(k) if v.abs_diff(k) < k / SETTLE => k,
                        _ => v,
                    }
                }),
            };
            if let Some(v) = value {
                next.insert(w.id.clone(), (root, v));
            }
        }
        if due {
            self.at = Some(now);
        }
        let figures = next.iter().map(|(id, (_, v))| (id.clone(), *v)).collect();
        self.mem = next;
        Readings { figures, measured }
    }
}

/// A note said once while it stays the same: a poll that meets the same trouble every few
/// seconds says it when it first meets it, and again only once it has changed or gone.
#[derive(Default)]
struct Once(Option<String>);

impl Once {
    /// Say `note` unless it was the last one said; `None` is all clear.
    fn say(&mut self, note: Option<String>) {
        if note != self.0 {
            if let Some(note) = &note {
                // Nowhere left to report a failed write to.
                let _ = writeln!(std::io::stderr(), "{note}");
            }
            self.0 = note;
        }
    }
}

/// The workloads a list carries, and how many running ones it leaves out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub workloads: Vec<Workload>,
    pub omitted: u32,
    /// How far the CI jobs among them could be read.
    pub(crate) jobs: Discovery,
}

/// What a look at the admission ledger found.
pub enum Ledger {
    Read(crate::admit::Held),
    /// Held by an admission: the last reading stands in.
    Busy,
    /// Said once, for as long as it stays so.
    Unreadable,
}

/// What listing the host's workloads keeps from one look to the next.
pub struct Lister {
    meter: Meter,
    /// The VM registry the running VMs are read from; `None` for the user's own
    /// ([`crate::vms::registry_dir`]).
    registry: Option<PathBuf>,
    /// The ledger's reservations as last read; `None` where it could not be.
    reserved_mib: Option<HashMap<OsString, u64>>,
    /// The CI jobs as last read; `None` until they are.
    jobs: Option<Vec<Job>>,
    ledger_said: Once,
    anomalies_said: Once,
    jobs_said: Once,
    dev_said: Once,
    names_said: Once,
}

impl Lister {
    /// A lister of the VMs in `registry`, or the user's own registry's when `None`.
    pub fn new(mem_every: Duration, registry: Option<PathBuf>) -> Self {
        Lister {
            meter: Meter::new(mem_every),
            registry,
            reserved_mib: None,
            jobs: None,
            ledger_said: Once::default(),
            anomalies_said: Once::default(),
            jobs_said: Once::default(),
            dev_said: Once::default(),
            names_said: Once::default(),
        }
    }

    /// The host's workloads now, bounded as [`bound_workloads`] bounds them, with what each
    /// holds on the host by ID as the meter last measured it. A ledger that cannot be read
    /// leaves the CI jobs unreserved.
    fn list(&mut self, cfg: &Config) -> WorkloadList {
        self.read_ledger(cfg);
        let (listed, readings) = self.look(cfg);
        WorkloadList {
            version: vk_hub_proto::WORKLOADS_VERSION,
            workloads: listed.workloads,
            omitted: listed.omitted,
            mem_bytes: readings.figures,
        }
    }

    /// Read the admission ledger for the reservations [`Lister::look`] gives the CI jobs,
    /// saying what goes wrong once. Not waited for: an admission holding the ledger gets on
    /// with it rather than queue behind, or ahead of, a poll every interval, and the
    /// reservations last read stand in until the next look finds it free. They are as fresh
    /// as an admission could make them anyway: a job's own changes only as it is admitted.
    pub fn read_ledger(&mut self, cfg: &Config) -> Ledger {
        match crate::admit::try_committed(&cfg.state_dir().join("admit")) {
            Ok(Some((held, anomalies))) => {
                self.ledger_said.say(None);
                self.anomalies_said
                    .say((!anomalies.is_empty()).then(|| anomalies.join("\n")));
                self.reserved_mib = Some(held.mem.iter().cloned().collect());
                Ledger::Read(held)
            }
            Ok(None) => Ledger::Busy,
            Err(e) => {
                self.ledger_said.say(Some(format!(
                    "virtkit: cannot read the admission ledger: {e:#}"
                )));
                self.reserved_mib = None;
                Ledger::Unreadable
            }
        }
    }

    /// How often the workloads' memory is measured.
    pub(crate) fn mem_every(&self) -> Duration {
        self.meter.every
    }

    /// The workloads with the reservations last read, and what each holds.
    pub(crate) fn look(&mut self, cfg: &Config) -> (Listed, Readings) {
        let sources = Sources::read(
            cfg,
            self.registry.as_deref(),
            self.reserved_mib.clone().unwrap_or_default(),
            &mut self.jobs,
            &mut self.jobs_said,
            &mut self.dev_said,
            &mut self.names_said,
        );
        let (found, omitted) = bound_workloads(workloads(&sources));
        // Read once for every tree measured, and only when one is: without the kernel's child
        // lists it is a scan of every process on the host.
        let mut links = None;
        let readings = self.meter.readings(&found, Instant::now(), |root| {
            let links = links.get_or_insert_with(crate::usage::Links::read);
            // Kept only if the root is still the process listed, after as before.
            let same = || crate::usage::proc_starttime(root.pid) == root.start;
            if root.start.is_some() && !same() {
                return None;
            }
            let held = crate::usage::tree_resident_in(root.pid, links)?;
            (root.start.is_none() || same()).then_some(held)
        });
        let listed = Listed {
            workloads: found.into_iter().map(|(w, _)| w).collect(),
            omitted,
            jobs: sources.discovery,
        };
        (listed, readings)
    }
}

/// `vk workloads`: print the list as one line of JSON — and with `watch`, a new line each time
/// it changes, looking every `every`, until stdin closes or stdout's reader goes. The memory
/// figures are measured every `mem_every` and as a VM appears.
pub fn run(cfg: &Config, watch: bool, every: Duration, mem_every: Duration) -> Result<()> {
    let mut lister = Lister::new(mem_every, None);
    // The reader holds stdin open for as long as it wants lists: its end is ours, even when
    // nothing changes and there is no write to fail.
    let done = watch.then(|| {
        let (tell, done) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            // An error reading it ends it all the same.
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            drop(tell);
        });
        done
    });
    emit(
        &mut std::io::stdout().lock(),
        done.as_ref().map(|done| (every, done)),
        || lister.list(cfg),
    )
}

/// Write `next`'s list to `out` as a line of JSON — and with `watch`, a new line each time it
/// changes, looking again every interval until its receiver hears from, or loses, its sender,
/// or until `out` fails. That end is only looked at once a line is out, so a reader that
/// closed it at once still gets one.
fn emit(
    out: &mut impl Write,
    watch: Option<(Duration, &Receiver<()>)>,
    mut next: impl FnMut() -> WorkloadList,
) -> Result<()> {
    let mut last = None;
    loop {
        let list = next();
        if last.as_ref() != Some(&list) {
            let mut line = serde_json::to_vec(&list)?;
            line.push(b'\n');
            // The reader has gone: nothing is left to do.
            if out.write_all(&line).and_then(|()| out.flush()).is_err() {
                return Ok(());
            }
            last = Some(list);
        }
        let Some((every, done)) = watch else {
            return Ok(());
        };
        if !matches!(done.recv_timeout(every), Err(RecvTimeoutError::Timeout)) {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use vk_hub_proto::{MAX_WORKLOADS, MAX_WORKLOADS_BYTES};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("vk-wl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(std::fs::canonicalize(&dir).unwrap())
    }

    fn entry(state_dir: &Path, created_secs: u64) -> VmEntry {
        serde_json::from_value(serde_json::json!({
            "state_dir": state_dir,
            "project_dir": "/src/app",
            "pid": std::process::id(),
            "label": "alpine:3.20",
            "exec_addr": "vsock-auto:///x/vsock.sock:4444",
            "created_secs": created_secs,
            "cpus": 2,
            "mem": "2G",
        }))
        .unwrap()
    }

    fn record(dir: &Path, entry: &VmEntry) {
        let registry = dir.join("vms");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::write(
            registry.join(format!("{}.json", crate::vms::slug(&entry.state_dir))),
            serde_json::to_vec(entry).unwrap(),
        )
        .unwrap();
    }

    /// Hold `dir`'s lock as a live `vk run` does, for as long as the file lives.
    fn hold(dir: &Path) -> std::fs::File {
        let f = std::fs::File::open(dir).unwrap();
        // SAFETY: the fd is owned by `f`, alive across the call.
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        f
    }

    /// The workload scan omits dead registrations and prunes their registry entries.
    #[test]
    fn only_a_live_registry_entry_is_a_workload() {
        let tmp = scratch("registry");
        let live = tmp.0.join("live");
        let stale = tmp.0.join("stale");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::create_dir_all(&stale).unwrap();
        record(&tmp.0, &entry(&live, 100));
        record(&tmp.0, &entry(&stale, 50));
        let _lock = hold(&live);
        let vms = crate::vms::running_in(&tmp.0.join("vms"));
        assert_eq!(vms.len(), 1);
        let found = workloads(&Sources {
            vms,
            ..Sources::default()
        });
        assert_eq!(found.len(), 1);
        let (w, root) = &found[0];
        assert_eq!(w.kind, WorkloadKind::Run);
        assert_eq!(w.id, crate::vms::slug(&live));
        assert_eq!(w.state_dir, live.display().to_string());
        assert_eq!(w.workspace.as_deref(), Some("/src/app"));
        assert_eq!(w.label.as_deref(), Some("alpine:3.20"));
        assert_eq!((w.cpus, w.mem_reserved_mib), (Some(2), Some(2048)));
        assert_eq!(w.started_at, Some(100));
        assert_eq!(root.map(|r| r.pid), i32::try_from(std::process::id()).ok());
        // The stale entry went with the read.
        assert_eq!(std::fs::read_dir(tmp.0.join("vms")).unwrap().count(), 1);
    }

    /// A live entry on a dev state dir is that environment, named as `vk dev list` names it.
    #[test]
    fn a_dev_environment_is_named_by_its_workspace_and_environment() {
        let tmp = scratch("dev");
        let base = tmp.0.join("dev");
        let env = base.join("app-dev");
        std::fs::create_dir_all(&env).unwrap();
        std::fs::write(
            env.join("dev.json"),
            serde_json::json!({
                "digest": "d",
                "booted_secs": 10,
                "created_by": "vk 0.80.0",
                "manifest": {"workspace": "/src/app", "environment": "dev", "workspace_folder": "/workdir"},
            })
            .to_string(),
        )
        .unwrap();
        let e = entry(&env, 200);
        let running = [crate::devlist::Running {
            state_dir: env.clone(),
            mem_used: None,
            mem: e.mem.clone(),
            pid: None,
        }];
        let dev = crate::devlist::running_rows(&base, &running);
        let found = workloads(&Sources {
            vms: vec![e.clone()],
            dev: dev.clone(),
            ..Sources::default()
        });
        let (w, _) = &found[0];
        assert_eq!(w.kind, WorkloadKind::Dev);
        assert_eq!(w.workspace.as_deref(), Some("/src/app"));
        assert_eq!(w.environment.as_deref(), Some("dev"));
        assert_eq!(w.guest_workspace.as_deref(), Some("/workdir"));
        // An alias only where there is an SSH setup to reach it through.
        assert_eq!(w.ssh_alias, None);
        let found = workloads(&Sources {
            vms: vec![e],
            ssh: HashSet::from([env.clone()]),
            dev,
            ..Sources::default()
        });
        assert_eq!(found[0].0.ssh_alias.as_deref(), Some("vk-app-dev"));
    }

    /// A CI job is named from its record and reserved at its ledger entry; one prepared by an
    /// older `vk`, with no record, is still reported, by its job dir's name.
    #[test]
    fn a_ci_job_is_named_by_its_record_and_reserved_by_the_ledger() {
        let tmp = scratch("jobs");
        let recorded = tmp.0.join("4242");
        let bare = tmp.0.join("77");
        let (found, omitted) = bound_workloads(workloads(&Sources {
            jobs: vec![
                Job {
                    dir: recorded.clone(),
                    supervisor: 11,
                    supervisor_start: None,
                    record: Some(JobRecord {
                        job_id: "4242".into(),
                        project: Some("acme/web".into()),
                        job_name: Some("test:unit".into()),
                        image: Some("rust:1.90".into()),
                        cpus: 4,
                        mem: "8G".into(),
                        job_url: Some("https://gitlab.example.com/acme/web/-/jobs/4242".into()),
                    }),
                    started_at: Some(300),
                },
                Job {
                    dir: bare.clone(),
                    supervisor: 12,
                    supervisor_start: None,
                    record: None,
                    started_at: Some(5),
                },
            ],
            reserved_mib: HashMap::from([("4242".into(), 6144)]),
            ..Sources::default()
        }));
        assert_eq!(omitted, 0);
        // Oldest first.
        let (old, new) = (&found[0], &found[1]);
        assert_eq!(old.0.job_id.as_deref(), Some("77"));
        assert_eq!((old.0.project.as_ref(), old.0.cpus), (None, None));
        assert_eq!(old.0.mem_reserved_mib, None);
        assert_eq!(old.1.map(|r| r.pid), Some(12));
        let w = &new.0;
        assert_eq!(w.kind, WorkloadKind::CiJob);
        assert_eq!(w.id, crate::vms::slug(&recorded));
        assert_eq!(w.project.as_deref(), Some("acme/web"));
        assert_eq!(w.job_name.as_deref(), Some("test:unit"));
        assert_eq!(w.label.as_deref(), Some("rust:1.90"));
        assert_eq!(
            w.job_url.as_deref(),
            Some("https://gitlab.example.com/acme/web/-/jobs/4242")
        );
        assert_eq!(old.0.job_url, None);
        assert_eq!((w.pid, w.cpus), (Some(11), Some(4)));
        assert_eq!(
            w.mem_reserved_mib,
            Some(6144),
            "the ledger's, not the 8G asked"
        );
        // Without a reservation, the size it boots at.
        let unreserved = workloads(&Sources {
            jobs: vec![Job {
                dir: recorded,
                supervisor: 11,
                supervisor_start: None,
                record: Some(JobRecord {
                    job_id: "4242".into(),
                    project: None,
                    job_name: None,
                    image: None,
                    cpus: 4,
                    mem: "8G".into(),
                    job_url: None,
                }),
                started_at: None,
            }],
            ..Sources::default()
        });
        assert_eq!(unreserved[0].0.mem_reserved_mib, Some(8192));
    }

    /// A look that cannot read the CI jobs keeps those last read whose supervisor still
    /// runs, and says so; before any were read, it says it knows of none.
    #[test]
    fn unreadable_jobs_stand_as_last_read() {
        let tmp = scratch("unreadable-jobs");
        // Not a directory: listing it fails.
        std::fs::write(tmp.0.join("jobs"), "").unwrap();
        let cfg = Config {
            state_dir: Some(tmp.0.clone()),
            ..Config::default()
        };
        // This process stands for a supervisor that runs on; one whose pid another process
        // took since is gone.
        let me = i32::try_from(std::process::id()).unwrap();
        let running = Job {
            dir: tmp.0.join("jobs/1"),
            supervisor: me,
            supervisor_start: crate::usage::proc_starttime(me),
            record: None,
            started_at: Some(7),
        };
        let gone = Job {
            dir: tmp.0.join("jobs/2"),
            supervisor_start: running.supervisor_start.map(|t| t + 1),
            ..running.clone()
        };
        let (mut a, mut b, mut c) = (Once::default(), Once::default(), Once::default());
        let mut read = |last: &mut Option<Vec<Job>>| {
            let s = Sources::read(
                &cfg,
                Some(&tmp.0),
                HashMap::new(),
                last,
                &mut a,
                &mut b,
                &mut c,
            );
            (
                s.jobs.iter().map(|j| j.dir.clone()).collect::<Vec<_>>(),
                s.discovery,
            )
        };
        assert_eq!(read(&mut None), (Vec::new(), Discovery::Unknown));
        let mut last = Some(vec![running.clone(), gone]);
        assert_eq!(
            read(&mut last),
            (vec![running.dir.clone()], Discovery::Stale)
        );
        // Readable and empty: they are gone.
        std::fs::remove_file(tmp.0.join("jobs")).unwrap();
        std::fs::create_dir(tmp.0.join("jobs")).unwrap();
        assert_eq!(read(&mut last), (Vec::new(), Discovery::Complete));
        assert!(last.is_some_and(|l| l.is_empty()));
    }

    /// A job dir counts only while its supervisor runs and names it.
    #[test]
    fn only_a_job_with_a_live_supervisor_is_a_workload() {
        let tmp = scratch("supervisors");
        let dead = tmp.0.join("1");
        let reused = tmp.0.join("2");
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::create_dir_all(&reused).unwrap();
        std::fs::create_dir_all(tmp.0.join(".shared")).unwrap();
        std::fs::write(dead.join("supervisor.pid"), "999999999").unwrap();
        // A live pid that is not this job's supervisor: this test process.
        std::fs::write(
            reused.join("supervisor.pid"),
            std::process::id().to_string(),
        )
        .unwrap();
        assert!(jobs(&tmp.0).unwrap().is_empty());
        assert!(jobs(&tmp.0.join("missing")).unwrap().is_empty());
        // A stray file is no job; a pidfile that cannot be read fails the look.
        std::fs::write(tmp.0.join("stray"), "").unwrap();
        assert!(jobs(&tmp.0).unwrap().is_empty());
        let unreadable = tmp.0.join("4");
        std::fs::create_dir_all(unreadable.join("supervisor.pid")).unwrap();
        assert!(jobs(&tmp.0).is_err());
        std::fs::remove_dir_all(&unreadable).unwrap();

        // A process whose arguments name the job dir, as a supervisor's do.
        let live = tmp.0.join("3");
        std::fs::create_dir_all(&live).unwrap();
        let mut child = crate::testchild::Kept::spawn(
            std::process::Command::new("sh")
                // Not a lone command, which a shell may exec in its own place, argv and all.
                .args(["-c", "sleep 30; :"])
                .arg(&live),
        );
        std::fs::write(live.join("supervisor.pid"), child.id().to_string()).unwrap();
        // Until the child has exec'd, its argv is still this process's.
        let mut found = jobs(&tmp.0).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while found.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            found = jobs(&tmp.0).unwrap();
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].dir, live);
        assert_eq!(u32::try_from(found[0].supervisor).ok(), Some(child.id()));
        assert!(found[0].record.is_none() && found[0].started_at.is_some());
    }

    /// A registry entry whose pid now names a process started after it was written — the
    /// lock outlived the run in a child — is reported without that pid, and not measured.
    #[test]
    fn a_reused_pid_is_neither_named_nor_measured() {
        // Two live entries with one pid: the lock an orphaned child kept of the first, and the
        // run that pid now is. Only the first loses it.
        let stale = entry(Path::new("/s/x"), 100);
        let live = entry(Path::new("/s/y"), 200);
        assert_eq!(stale.pid, live.pid);
        let found = workloads(&Sources {
            reused: HashSet::from([stale.state_dir.clone()]),
            vms: vec![stale, live.clone()],
            ..Sources::default()
        });
        assert_eq!((found[0].0.pid, found[0].1), (None, None));
        assert_eq!(found[1].0.pid, Some(live.pid));
        assert_eq!(found[1].1.map(|r| r.pid), i32::try_from(live.pid).ok());
        // Without its start in ticks, by the wall clock: this process started long after 100
        // and before now.
        let now = crate::vms::unix_now();
        assert!(!started_by(&entry(Path::new("/s/x"), 100)));
        assert!(started_by(&entry(Path::new("/s/x"), now)));
        let gone = VmEntry {
            pid: 999_999_999,
            ..entry(Path::new("/s/x"), now)
        };
        assert!(!started_by(&gone));
    }

    /// An entry that has its process's start in ticks is checked against that alone: a
    /// wall clock stepped since it was written neither makes a live run's pid look reused nor
    /// lets another process pass for it.
    #[test]
    fn a_pid_is_told_by_its_start_in_ticks() {
        let me = i32::try_from(std::process::id()).unwrap();
        let ticks = crate::usage::proc_starttime(me).unwrap();
        let stepped = VmEntry {
            pid_start_ticks: Some(ticks),
            // Written, by the wall clock, long before this process started.
            ..entry(Path::new("/s/x"), 100)
        };
        assert!(started_by(&stepped));
        let other = VmEntry {
            pid_start_ticks: Some(ticks + 1),
            ..entry(Path::new("/s/x"), crate::vms::unix_now())
        };
        assert!(!started_by(&other));
        // An entry from an older `vk` still reads, without them.
        assert_eq!(entry(Path::new("/s/x"), 100).pid_start_ticks, None);
    }

    /// Include an indexed name in the budget fixtures.
    /// The root of pid `pid`, of a start unknown.
    fn root(pid: i32) -> Root {
        Root { pid, start: None }
    }

    fn vm(i: usize, kind: WorkloadKind) -> (Workload, Option<Root>) {
        let dir = PathBuf::from(format!("/s/{i}"));
        let mut w = workloads(&Sources {
            vms: vec![entry(&dir, i as u64)],
            names: HashMap::from([(dir, format!("vm-{i}"))]),
            ..Sources::default()
        })
        .remove(0);
        w.0.kind = kind;
        w
    }

    /// Past the cap CI jobs are kept first, then the newest of the rest; what is left out is
    /// counted, and what is kept is oldest first.
    #[test]
    fn the_list_is_capped_keeping_ci_jobs_then_the_newest() {
        let mut all: Vec<_> = (0..MAX_WORKLOADS + 10)
            .map(|i| vm(i, WorkloadKind::Run))
            .collect();
        all.push(vm(0, WorkloadKind::CiJob));
        let (kept, omitted) = bound_workloads(all);
        assert_eq!((kept.len(), omitted), (MAX_WORKLOADS, 11));
        assert_eq!(
            kept[0].0.kind,
            WorkloadKind::CiJob,
            "the oldest, but a CI job"
        );
        assert!(
            kept.iter()
                .all(|(w, _)| w.kind == WorkloadKind::CiJob || w.started_at != Some(0)),
            "the oldest run is left out"
        );
        assert_eq!(kept[1].0.started_at, Some(11));
        assert!(
            kept.windows(2)
                .all(|p| p[0].0.started_at <= p[1].0.started_at)
        );
    }

    /// Long strings are made display-safe and cut, and the list stops at its byte budget.
    #[test]
    fn the_list_fits_its_budget() {
        let long = format!("a\u{1b}[2J{}", "é".repeat(10_000));
        let all: Vec<_> = (0..MAX_WORKLOADS)
            .map(|i| {
                let mut w = vm(i, WorkloadKind::Run);
                w.0.label = Some(long.clone());
                w.0.workspace = Some(long.clone());
                w.0.state_dir = long.clone();
                w
            })
            .collect();
        let (kept, omitted) = bound_workloads(all);
        assert!(omitted > 0 && !kept.is_empty());
        assert_eq!(kept.len() + omitted as usize, MAX_WORKLOADS);
        assert!(kept.iter().all(|(w, _)| w.name.is_some()));
        let w = &kept[0].0;
        assert_eq!(w.state_dir.chars().count(), vk_hub_proto::MAX_DISPLAY);
        assert!(!w.state_dir.contains('\u{1b}'));
        let list = WorkloadList {
            workloads: kept.into_iter().map(|(w, _)| w).collect(),
            ..Default::default()
        };
        let envelope = serde_json::to_vec(&WorkloadList::default()).unwrap().len();
        assert!(serde_json::to_vec(&list).unwrap().len() <= MAX_WORKLOADS_BYTES + envelope);
    }

    /// `w` with every string it shows at its longest, in characters of `c`'s width.
    fn filled(mut w: Workload, c: char) -> Workload {
        let long = c.to_string().repeat(vk_hub_proto::MAX_DISPLAY);
        w.state_dir = long.clone();
        for s in [
            &mut w.label,
            &mut w.project,
            &mut w.job_name,
            &mut w.job_id,
            &mut w.workspace,
            &mut w.environment,
        ] {
            *s = Some(long.clone());
        }
        w
    }

    /// What `w` takes of the budget.
    fn cost(w: &Workload) -> usize {
        let mut w = w.clone();
        assert!(vk_hub_proto::make_display_safe(&mut w));
        serde_json::to_vec(&w).unwrap().len() + 1
    }

    /// The budget stops the list at the first workload past it: an older one that would
    /// still fit is not kept over the newer one left out.
    #[test]
    fn the_budget_stops_at_the_first_that_does_not_fit() {
        let big = |i: usize| {
            let (w, root) = vm(1000 + i, WorkloadKind::Run);
            (filled(w, 'é'), root)
        };
        let unit = cost(&big(0).0);
        let small = vm(1, WorkloadKind::Run);
        // Less the byte the array's brackets take over the commas `cost` counts.
        let budget = MAX_WORKLOADS_BYTES - 1;
        let mut n = budget / unit;
        if budget - n * unit < cost(&small.0) {
            n -= 1;
        }
        let (huge, root) = vm(500, WorkloadKind::Run);
        let huge = (filled(huge, '𝄞'), root);
        // The newest fill all but room for the small one, which the huge one overruns.
        assert!(n * unit + cost(&small.0) <= budget);
        assert!(n * unit + cost(&huge.0) > budget);
        let mut all: Vec<_> = (0..n).map(big).collect();
        all.push(huge);
        all.push(small);
        let (kept, omitted) = bound_workloads(all);
        assert_eq!((kept.len(), omitted), (n, 2));
        assert!(kept.iter().all(|(w, _)| w.started_at >= Some(1000)));
    }

    /// Name lookup precedes display sanitization, even when paths collide or are truncated.
    #[test]
    fn a_name_follows_the_recorded_state_dir() {
        let plain = PathBuf::from("/s/ab");
        let control = PathBuf::from("/s/a\u{1}b");
        let long = PathBuf::from(format!("/s/{}", "d".repeat(vk_hub_proto::MAX_DISPLAY)));
        let (found, _) = bound_workloads(workloads(&Sources {
            vms: vec![entry(&plain, 1), entry(&control, 2), entry(&long, 3)],
            names: HashMap::from([
                (control.clone(), "other".to_string()),
                (long.clone(), "deep".to_string()),
            ]),
            ..Sources::default()
        }));
        let name = |dir: &Path| {
            let w = &found
                .iter()
                .find(|(w, _)| w.id == crate::vms::slug(dir))
                .unwrap()
                .0;
            w.name.clone()
        };
        assert_eq!(found[0].0.state_dir, found[1].0.state_dir);
        assert_eq!(name(&plain), None);
        assert_eq!(name(&control).as_deref(), Some("other"));
        assert_eq!(name(&long).as_deref(), Some("deep"));
    }

    /// What a link is built of is listed as it is or not at all.
    #[test]
    fn a_link_s_parts_are_left_out_rather_than_altered() {
        let (mut w, root) = vm(0, WorkloadKind::Dev);
        w.ssh_alias = Some("vk-app".into());
        w.guest_workspace = Some("/work\u{202e}dir".into());
        let (kept, _) = bound_workloads(vec![(w.clone(), root)]);
        assert_eq!(kept[0].0.ssh_alias.as_deref(), Some("vk-app"));
        assert_eq!(kept[0].0.guest_workspace, None);
        w.guest_workspace = Some("/workdir".into());
        let (kept, _) = bound_workloads(vec![(w, root)]);
        assert_eq!(kept[0].0.guest_workspace.as_deref(), Some("/workdir"));
    }

    /// A workload is measured when it first appears and then once every interval; between,
    /// the last figure is repeated. One gone is dropped.
    #[test]
    fn memory_is_measured_at_its_own_cadence() {
        let mut meter = Meter::new(Duration::from_secs(30));
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0);
        let mut measure = |root: Root| {
            calls.set(calls.get() + 1);
            Some(u64::try_from(root.pid).unwrap() * 10)
        };
        let a = vm(1, WorkloadKind::Run);
        let mut b = vm(2, WorkloadKind::Run);
        b.1 = Some(root(2));
        let mut a1 = a.clone();
        a1.1 = Some(root(1));
        let first = meter.readings(std::slice::from_ref(&a1), t0, &mut measure);
        assert_eq!(first.figures.get(&a1.0.id), Some(&10));
        assert_eq!(first.measured, first.figures);
        // Between: the new one alone is measured.
        let second = meter.readings(
            &[a1.clone(), b.clone()],
            t0 + Duration::from_secs(5),
            &mut measure,
        );
        assert_eq!(second.figures.len(), 2);
        assert_eq!(second.figures.get(&b.0.id), Some(&20));
        assert_eq!(second.measured, BTreeMap::from([(b.0.id.clone(), 20)]));
        let third = meter.readings(
            &[a1.clone(), b.clone()],
            t0 + Duration::from_secs(10),
            &mut measure,
        );
        assert!(third.measured.is_empty());
        // Due again: both.
        let later = meter.readings(
            std::slice::from_ref(&b),
            t0 + Duration::from_secs(31),
            &mut measure,
        );
        assert_eq!(later.figures.len(), 1, "a is gone");
        assert_eq!(calls.get(), 3);
    }

    /// A workload that has lost its process — its pid found reused — has no figure at once,
    /// not the last one repeated until the next measurement is due.
    #[test]
    fn a_workload_without_a_process_has_no_figure() {
        let mut meter = Meter::new(Duration::from_secs(30));
        let t0 = Instant::now();
        let mut w = vm(1, WorkloadKind::Run);
        w.1 = Some(root(1));
        let first = meter.readings(std::slice::from_ref(&w), t0, |_| Some(10));
        assert_eq!(first.figures.get(&w.0.id), Some(&10));
        w.1 = None;
        let later = meter.readings(
            std::slice::from_ref(&w),
            t0 + Duration::from_secs(5),
            |_| panic!("nothing to measure"),
        );
        assert_eq!(later, Readings::default());
    }

    /// A workload whose root changed — a job dir the next job took, whatever its pid — is
    /// measured at once, its last figure, of the root before, dropped.
    #[test]
    fn a_workload_of_another_process_is_measured_anew() {
        let mut meter = Meter::new(Duration::from_secs(30));
        let t0 = Instant::now();
        let mut w = vm(1, WorkloadKind::CiJob);
        w.1 = Some(root(1));
        meter.readings(std::slice::from_ref(&w), t0, |_| Some(1000));
        w.1 = Some(root(2));
        let later = meter.readings(
            std::slice::from_ref(&w),
            t0 + Duration::from_secs(5),
            |_| Some(1010),
        );
        assert_eq!(later.figures[&w.0.id], 1010);
        assert_eq!(later.measured[&w.0.id], 1010);
        // The same pid, started anew.
        w.1 = Some(Root {
            pid: 2,
            start: Some(9),
        });
        let again = meter.readings(
            std::slice::from_ref(&w),
            t0 + Duration::from_secs(6),
            |_| Some(1020),
        );
        assert_eq!(again.figures[&w.0.id], 1020);
        assert_eq!(again.measured[&w.0.id], 1020);
    }

    /// A new measurement within a sixteenth of the last figure leaves it standing; one past
    /// that replaces it.
    #[test]
    fn a_jittering_figure_stays_put() {
        let mut meter = Meter::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let mut w = vm(1, WorkloadKind::Run);
        w.1 = Some(root(1));
        let at = |secs| t0 + Duration::from_secs(secs);
        let read = |meter: &mut Meter, secs, v: u64| {
            meter
                .readings(std::slice::from_ref(&w), at(secs), |_| Some(v))
                .figures[&w.0.id]
        };
        assert_eq!(read(&mut meter, 0, 1600), 1600);
        assert_eq!(read(&mut meter, 2, 1690), 1600);
        let r = meter.readings(std::slice::from_ref(&w), at(3), |_| Some(1650));
        assert_eq!((r.figures[&w.0.id], r.measured[&w.0.id]), (1600, 1650));
        assert_eq!(read(&mut meter, 4, 1510), 1600);
        assert_eq!(read(&mut meter, 6, 1700), 1700);
    }

    /// Wired to the process tree: a live child is measured, a dead root is not.
    #[test]
    fn a_live_process_tree_is_measured() {
        let mut child =
            crate::testchild::Kept::spawn(std::process::Command::new("sleep").arg("30"));
        let mut w = vm(1, WorkloadKind::Run);
        w.1 = i32::try_from(child.id()).ok().map(root);
        let mut gone = vm(2, WorkloadKind::Run);
        gone.1 = Some(root(i32::MAX));
        let mut meter = Meter::new(Duration::from_secs(30));
        let links = crate::usage::Links::read();
        let mem = meter.readings(&[w.clone(), gone.clone()], Instant::now(), |root| {
            crate::usage::tree_resident_in(root.pid, &links)
        });
        let mem = mem.figures;
        let _ = child.kill();
        let _ = child.wait();
        assert!(mem.get(&w.0.id).is_some_and(|&b| b > 0), "{mem:?}");
        assert!(!mem.contains_key(&gone.0.id));
    }

    fn listed(omitted: u32) -> WorkloadList {
        WorkloadList {
            version: vk_hub_proto::WORKLOADS_VERSION,
            omitted,
            ..WorkloadList::default()
        }
    }

    fn lines(out: &[u8]) -> Vec<WorkloadList> {
        std::str::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Watching, a line goes out at once and then only on a change, until the reader's end
    /// closes.
    #[test]
    fn a_watch_writes_a_line_at_start_and_on_each_change() {
        let (tell, done) = std::sync::mpsc::channel();
        let mut tell = Some(tell);
        let mut lists = [listed(0), listed(0), listed(1)].into_iter();
        let mut calls = 0;
        let mut out = Vec::new();
        emit(&mut out, Some((Duration::ZERO, &done)), || {
            calls += 1;
            lists.next().unwrap_or_else(|| {
                // The reader closes its end.
                tell.take();
                listed(1)
            })
        })
        .unwrap();
        assert_eq!(lines(&out), [listed(0), listed(1)]);
        assert_eq!(calls, 4);
    }

    /// A reader whose end is closed from the start still gets its line; without a watch, one
    /// line is all.
    #[test]
    fn a_closed_end_still_gets_one_line() {
        let (tell, done) = std::sync::mpsc::channel::<()>();
        drop(tell);
        let mut out = Vec::new();
        emit(&mut out, Some((Duration::from_secs(60), &done)), || {
            listed(3)
        })
        .unwrap();
        assert_eq!(lines(&out), [listed(3)]);
        let mut out = Vec::new();
        let mut calls = 0;
        emit(&mut out, None, || {
            calls += 1;
            listed(0)
        })
        .unwrap();
        assert_eq!((lines(&out).len(), calls), (1, 1));
    }

    /// A reader gone from stdout ends the watch, with nothing to report.
    #[test]
    fn a_gone_reader_ends_the_watch() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (_tell, done) = std::sync::mpsc::channel::<()>();
        let mut omitted = 0;
        emit(&mut Gone, Some((Duration::ZERO, &done)), || {
            omitted += 1;
            listed(omitted)
        })
        .unwrap();
        assert_eq!(omitted, 1);
    }
}
