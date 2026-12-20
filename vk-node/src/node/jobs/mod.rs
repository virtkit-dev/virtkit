//! Placed jobs (protocol version [`vk_hub_proto::JOBS`]): reservations the hub asks this node
//! to hold, the jobs it starts on them, their output and their results. See
//! `docs/gitlab-dispatch.md`.

pub mod artifacts;
pub mod cache;
pub mod driver;
pub mod env;
pub mod guest;
pub mod journal;
pub mod ledger;
pub mod mask;
pub mod script;
pub mod settings;
#[cfg(test)]
mod testkit;
pub mod trace;
pub mod transfer;
pub mod vars;

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use vk_core::addr::SocketAddr;
use vk_hub_proto::dispatch::{
    Held, HeldJob, HubJobMsg, JobStart, LeaseEnd, LeaseState, MAX_OUTPUT_CHUNK, NodeJobMsg,
    OUTPUT_WINDOW, OfferReply, Refusal, RunState,
};
use vk_hub_proto::egress::EgressReport;
use vk_hub_proto::job::{CiJob, FailureClass, JobResult, JobSpec, MAX_JOB_SPEC};

use crate::config::Config;
use journal::Meta;
use ledger::{Gate, Ledger, Limits};
use trace::Trace;
use vars::Vars;

/// What the cache and artifact stages need of a running job.
pub struct StageCtx<'a> {
    pub cfg: &'a Config,
    pub job: &'a CiJob,
    pub vars: &'a Vars,
    /// The job VM's exec channel.
    pub addr: SocketAddr,
    /// The guest user the job's steps run as; `None` for the image's own.
    pub user: Option<String>,
    /// `CI_PROJECT_DIR`, in the guest.
    pub project_dir: String,
    pub trace: &'a Trace,
    /// A private host directory of this job's, for archives in transit.
    pub scratch: &'a Path,
    /// Raised when the job is canceled or times out: a transfer under way stops.
    pub cancel: &'a CancellationToken,
    /// The registry access the hub gave the job, if any.
    pub registry: Option<&'a vk_hub_proto::dispatch::JobRegistry>,
}

impl StageCtx<'_> {
    /// `stage` run by `f` up to `attempts` times, as gitlab-runner retries a stage: each
    /// failure but the last a warning, none once the job is stopped.
    pub async fn attempted<F, Fut>(&self, stage: &str, attempts: u32, mut f: F) -> Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let mut attempt = 1;
        loop {
            match f().await {
                Ok(()) => return Ok(()),
                Err(e) if attempt < attempts && !self.cancel.is_cancelled() => {
                    self.trace.warning(&format!("{e:#}"));
                    attempt += 1;
                    self.trace
                        .print(&format!("Retrying {stage}, attempt {attempt}"));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// How often a result is repeated until the hub records it.
const RESULT_REPEAT: Duration = Duration::from_secs(15);

/// How long a driver may take to write its pid before a missing one means it is gone.
const DRIVER_START: Duration = Duration::from_secs(10);

/// A job's stage as last told the hub.
#[derive(Clone, PartialEq)]
struct Told {
    stage: String,
    /// What the stage was doing.
    activity: Option<vk_hub_proto::dispatch::Activity>,
    /// The VM's size, once prepare sized it.
    guest: Option<vk_hub_proto::dispatch::GuestSize>,
}

impl Told {
    fn running(self) -> RunState {
        RunState::Running {
            stage: self.stage,
            activity: self.activity,
            guest: self.guest,
        }
    }
}

/// A job the node holds, as the session follows it.
struct Track {
    dir: PathBuf,
    meta: Meta,
    /// The hub has stored the output up to here.
    acked: u64,
    /// Sent up to here this session.
    sent: u64,
    /// A job held across a reconnect waits for the hub's ack before it resends.
    awaiting_ack: bool,
    /// The hub canceled the job instead of acking it after a reconnect: it has ended the job
    /// or never knew it, and wants no output, only the result that lets the node drop it.
    disowned: bool,
    /// Raised once the node's cleanup after the job's lost driver has ended, when one was
    /// started: the result is written then.
    cleaning: Option<Arc<AtomicBool>>,
    /// The stage last told, what it was doing, and the VM's size.
    told: Option<Told>,
    /// The egress report last read, by its journal file's stamp, and the highest revision told
    /// this session.
    egress_told: Option<(journal::Stamp, u64)>,
    result: Option<JobResult>,
    result_told: Option<Instant>,
    started: Instant,
}

struct State {
    ledger: Ledger,
    jobs: BTreeMap<String, Track>,
    /// Why the last offer was refused, logged when it changes; `None` once one is granted.
    refused: Option<(Refusal, Option<String>)>,
    /// When an offer short of disk may scan the caches again (see [`Jobs::handle`]).
    offer_reclaim: crate::admit::Backoff,
    /// The same for a job started without a live reservation: apart, as it keeps the images
    /// its last run booted, so what a scan for an offer found out of reach says nothing of it.
    start_reclaim: crate::admit::Backoff,
}

impl State {
    /// Whether the node takes new placed work: never on a host running its own runner, or when
    /// unfinished placed jobs and reservations reach the smaller of the hub's ceiling and the
    /// node's own limit. A reserved job counts once, as the reservation until it starts.
    /// Lowering the ceiling leaves running jobs alone.
    fn gate(&self, intake: Intake) -> Gate {
        if intake.runner {
            return Gate::Runner;
        }
        if !intake.ready {
            return Gate::NotReady;
        }
        let held = (self.jobs.values().filter(|t| t.result.is_none()).count())
            .saturating_add(self.ledger.count());
        let full = |n: u32| held >= usize::try_from(n).unwrap_or(usize::MAX);
        // Report the hub's ceiling when it is at or below the node's own limit.
        match (intake.ceiling, intake.limit) {
            (Some(ceiling), limit) if full(ceiling) && limit.is_none_or(|l| ceiling <= l) => {
                Gate::Ceiling { ceiling, held }
            }
            (_, Some(limit)) if full(limit) => Gate::Concurrency { limit, held },
            _ => Gate::Open,
        }
    }
}

/// What the node takes of new placed work, from its steering state.
#[derive(Clone, Copy, Debug)]
pub struct Intake {
    /// The node takes new work: [`ready`].
    pub ready: bool,
    /// The hub's concurrency ceiling, from the applied desired state.
    pub ceiling: Option<u32>,
    /// The host runs a gitlab-runner of its own with the vk executor
    /// ([`vk_hub_proto::PlacedIntake::runner`]).
    pub runner: bool,
    /// The node's own limit ([`vk_hub_proto::PlacedIntake::limit`]).
    pub limit: Option<u32>,
}

/// Every reservation and placed job this node holds, for the sessions of `vk node run`.
pub struct Jobs {
    /// `<state_dir>/node/jobs`.
    dir: PathBuf,
    cfg: Arc<Config>,
    state: Mutex<State>,
    /// Starts a job's driver: [`Jobs::spawn`], or a test's stand-in.
    spawner: Spawner,
    /// Cleans up after a job whose driver is gone: [`Jobs::clean_up`], or a test's stand-in.
    cleaner: Cleaner,
}

/// Starts the driver of the job journaled in a dir, handing it the job's ledger entry.
type Spawner = fn(&Jobs, &Path, Option<crate::admit::Reservation>) -> Result<()>;

/// Starts the executor's cleanup of the job journaled in a dir, raising the flag once it has
/// ended.
type Cleaner = fn(&Jobs, &Path, Arc<AtomicBool>) -> Result<()>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the node admits a placed job's envelope against, from its configuration.
pub fn limits(cfg: &Config) -> Result<Limits> {
    let ctx_jobs = cfg.state_dir().join("jobs");
    let vm = &cfg.executor.vm;
    Ok(Limits {
        admit_dir: cfg.state_dir().join("admit"),
        jobs_dir: ctx_jobs.clone(),
        reclaim: Some(ledger::evicting(
            cfg.state_dir().to_path_buf(),
            cfg.image_cache_idle(),
            ctx_jobs,
        )),
        budget_mib: crate::vm::budget_mib(cfg).transpose()?,
        disk_admission: cfg.executor.schedule.disk_admission.unwrap_or(true),
        max_cpus: vm.max_cpus.unwrap_or(vm.cpus),
        cpu_budget: crate::vm::cpu_budget(cfg),
    })
}

impl Jobs {
    /// The jobs journaled under `node_dir/jobs`, as a restarted node finds them.
    pub fn open(node_dir: &Path, cfg: Arc<Config>) -> Result<Arc<Jobs>> {
        let limits = limits(&cfg)?;
        Ok(Self::open_with(
            node_dir,
            cfg,
            limits,
            Jobs::spawn,
            Jobs::clean_up,
        ))
    }

    fn open_with(
        node_dir: &Path,
        cfg: Arc<Config>,
        limits: Limits,
        spawner: Spawner,
        cleaner: Cleaner,
    ) -> Arc<Jobs> {
        let dir = node_dir.join("jobs");
        let mut jobs = BTreeMap::new();
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Some(id) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            let path = entry.path();
            if !vk_hub_proto::valid_id(&id) {
                continue;
            }
            let Ok(meta) = journal::read_meta(&path) else {
                // Taken down before it was accepted: the hub never heard of it.
                let _ = std::fs::remove_dir_all(&path);
                continue;
            };
            jobs.insert(
                id,
                Track {
                    result: journal::read_result(&path),
                    dir: path,
                    meta,
                    acked: 0,
                    sent: 0,
                    awaiting_ack: true,
                    disowned: false,
                    cleaning: None,
                    told: None,
                    egress_told: None,
                    result_told: None,
                    started: Instant::now(),
                },
            );
        }
        Arc::new(Jobs {
            dir,
            cfg,
            state: Mutex::new(State {
                ledger: Ledger::new(limits),
                jobs,
                refused: None,
                offer_reclaim: crate::admit::Backoff::default(),
                start_reclaim: crate::admit::Backoff::default(),
            }),
            spawner,
            cleaner,
        })
    }

    /// A session at [`vk_hub_proto::JOBS`] has started: everything held, for `held`. Output
    /// resumes from the offset the hub acks.
    pub fn held(&self, now: Instant) -> NodeJobMsg {
        let mut state = lock(&self.state);
        let reservations = state.ledger.held(now);
        let mut jobs = Vec::new();
        for (id, t) in &mut state.jobs {
            t.awaiting_ack = true;
            t.disowned = false;
            t.sent = t.acked;
            t.result_told = None;
            // The latest report goes again: the hub keeps the highest revision.
            t.egress_told = None;
            let stage = journal::read_stage(&t.dir);
            let activity = stage.as_deref().and_then(|s| stage_activity(&t.dir, s));
            t.told = stage.map(|stage| Told {
                stage,
                activity,
                guest: journal::read_guest(&t.dir),
            });
            let finished = t.result.is_some();
            jobs.push(HeldJob {
                job: id.clone(),
                state: match (finished, &t.told) {
                    (true, _) => RunState::Finished,
                    (false, Some(told)) => told.clone().running(),
                    (false, None) => RunState::Accepted,
                },
                output_len: journal::output_len(&t.dir),
                finished,
            });
        }
        NodeJobMsg::Held(Held { reservations, jobs })
    }

    /// The answers to a message from the hub, taking new work as `intake` says.
    ///
    /// An ask short of disk that evicting cached images could fit is refused under the state
    /// lock, the lock dropped while [`Limits::reclaim`] evicts, and, once that has freed
    /// anything, decided afresh on whatever the state has become, at the time it is decided
    /// but on the `intake` the message arrived with. Dropping the lock frees the node's other
    /// users of the state, not the session: it answers one message at a time, so this reply and
    /// everything after it, heartbeats included, wait for the eviction. A scan that freed
    /// nothing is repeated only when [`crate::admit::Backoff`] says so.
    pub fn handle(&self, msg: HubJobMsg, intake: Intake, now: Instant) -> Vec<NodeJobMsg> {
        let mut state = lock(&self.state);
        match msg {
            HubJobMsg::Offer {
                reservation,
                envelope,
                lease_secs,
            } => {
                let gate = state.gate(intake);
                let mut offered = state
                    .ledger
                    .offer(&reservation, envelope, lease_secs, gate, now);
                if let Some(need) = offered.reclaim
                    && state.offer_reclaim.due(need, Instant::now())
                {
                    let limits = state.ledger.limits().clone();
                    drop(state);
                    let done = limits.reclaim(need, &[]);
                    state = lock(&self.state);
                    state.offer_reclaim.record(need, done, Instant::now());
                    if done.freed > 0 {
                        let gate = state.gate(intake);
                        offered = state.ledger.offer(
                            &reservation,
                            envelope,
                            lease_secs,
                            gate,
                            Instant::now(),
                        );
                    }
                }
                let reply = offered.reply;
                if let Some(line) = refusal_change(&mut state.refused, &reply) {
                    say!("{line}");
                }
                vec![NodeJobMsg::OfferReply { reservation, reply }]
            }
            HubJobMsg::Renew {
                reservation,
                lease_secs,
            } => {
                let state = state.ledger.renew(&reservation, lease_secs, now);
                vec![NodeJobMsg::Lease { reservation, state }]
            }
            HubJobMsg::Release { reservation } => {
                let state = state.ledger.release(&reservation);
                vec![NodeJobMsg::Lease { reservation, state }]
            }
            HubJobMsg::Start(start) => {
                let (mut msgs, reclaim) = self.start(&mut state, &start, intake);
                if let Some(need) = reclaim
                    && state.start_reclaim.due(need, Instant::now())
                {
                    let limits = state.ledger.limits().clone();
                    drop(state);
                    let done = limits.reclaim(need, &self.last_booted(&start.spec));
                    let mut state = lock(&self.state);
                    state.start_reclaim.record(need, done, Instant::now());
                    if done.freed > 0 {
                        msgs = self.start(&mut state, &start, intake).0;
                    }
                }
                msgs
            }
            HubJobMsg::OutputAck { job, offset } => {
                if let Some(t) = state.jobs.get_mut(&job) {
                    let len = journal::output_len(&t.dir);
                    let offset = offset.min(len);
                    if t.awaiting_ack || offset > t.sent {
                        t.sent = offset;
                    }
                    t.awaiting_ack = false;
                    t.acked = offset;
                }
                Vec::new()
            }
            HubJobMsg::Cancel { job, mode } => match state.jobs.get_mut(&job) {
                Some(t) => {
                    // The hub acks every job it knows before it cancels the rest.
                    if t.awaiting_ack {
                        t.disowned = true;
                    }
                    // Finished: its result follows, or already did.
                    if t.result.is_none()
                        && let Err(e) = journal::write_cancel(&t.dir, mode)
                    {
                        say!("canceling job {job}: {e:#}");
                    }
                    Vec::new()
                }
                None => vec![NodeJobMsg::Job {
                    job,
                    state: RunState::Refused {
                        reason: Refusal::Invalid,
                        message: Some("this node does not hold that job".into()),
                    },
                }],
            },
            HubJobMsg::Recorded { job } => {
                if let Some(t) = state.jobs.get(&job)
                    && t.result.is_some()
                {
                    let dir = t.dir.clone();
                    state.jobs.remove(&job);
                    if let Err(e) = std::fs::remove_dir_all(&dir) {
                        say!("removing {}: {e}", dir.display());
                    }
                }
                Vec::new()
            }
        }
    }

    /// Start `start`, or refuse it: the messages saying which, and where it was refused for
    /// want of disk that evicting cached images might free, how much, for [`Jobs::handle`] to
    /// free outside the state lock and start it again. Nothing is taken from `state` on that
    /// refusal, so the second call decides it afresh.
    fn start(
        &self,
        state: &mut State,
        start: &JobStart,
        intake: Intake,
    ) -> (Vec<NodeJobMsg>, Option<u64>) {
        let job = start.job.clone();
        let refused = |reason: Refusal, message: String| {
            vec![NodeJobMsg::Job {
                job: job.clone(),
                state: RunState::Refused {
                    reason,
                    message: Some(message),
                },
            }]
        };
        if !vk_hub_proto::valid_id(&job) {
            return (refused(Refusal::Invalid, "malformed job ID".into()), None);
        }
        // Redelivered: answered from the journal, never run twice.
        if let Some(t) = state.jobs.get(&job) {
            let run = match (&t.result, journal::read_stage(&t.dir)) {
                (Some(_), _) => RunState::Finished,
                (None, Some(stage)) => RunState::Running {
                    activity: stage_activity(&t.dir, &stage),
                    stage,
                    guest: journal::read_guest(&t.dir),
                },
                (None, None) => RunState::Accepted,
            };
            return (vec![NodeJobMsg::Job { job, state: run }], None);
        }
        let JobSpec::GitlabCi(spec) = &start.spec;
        let spec_len = serde_json::to_vec(&start.spec).map_or(usize::MAX, |b| b.len());
        if spec_len > MAX_JOB_SPEC {
            return (
                refused(Refusal::Invalid, "the spec is over 512 KiB".into()),
                None,
            );
        }
        let gitlab_id = spec.job.id;
        if gitlab_id == 0 || env::place(&self.cfg, spec, &meta_for(0, 0, spec)).is_err() {
            return (
                refused(Refusal::Invalid, "the spec names no runnable job".into()),
                None,
            );
        }
        let name = gitlab_id.to_string();
        // The ledger entry the job holds: its reservation's, renamed to the job, or a fresh
        // one for a job placed without one, past the gate.
        let gate = state.gate(intake);
        let mut msgs = Vec::new();
        let taken = start
            .reservation
            .as_deref()
            .and_then(|r| state.ledger.take(r));
        let held = match (taken, gate) {
            (Some((_, held)), _) => {
                if let Some(r) = &start.reservation {
                    msgs.push(NodeJobMsg::Lease {
                        reservation: r.clone(),
                        state: LeaseState::Gone {
                            why: LeaseEnd::Started,
                        },
                    });
                }
                held
            }
            (None, gate) => {
                if let Some((reason, message)) = gate.refusal() {
                    let message = message.unwrap_or_else(|| "the node takes no new work".into());
                    return (refused(reason, message), None);
                }
                match state.ledger.admit(&name, &start.envelope) {
                    Ok(held) => held,
                    Err(r) => {
                        let reason = match start.reservation {
                            Some(_) => Refusal::NoReservation,
                            None => r.reason,
                        };
                        return (refused(reason, r.message), r.reclaim);
                    }
                }
            }
        };
        // Past the take, a refusal goes out with the end of the reservation it consumed.
        let refused_after = |msgs: Vec<NodeJobMsg>, reason, message| {
            let mut out = refused(reason, message);
            out.extend(msgs.into_iter().map(|m| match m {
                NodeJobMsg::Lease { reservation, .. } => NodeJobMsg::Lease {
                    reservation,
                    state: LeaseState::Gone {
                        why: LeaseEnd::Released,
                    },
                },
                m => m,
            }));
            out
        };
        let held = match held.map(|r| match r.name() == name {
            true => Ok(r),
            false => r.rename(&state.ledger.limits().admit_dir, &name),
        }) {
            None => None,
            Some(Ok(r)) => Some(r),
            Some(Err(e)) => {
                return (
                    refused_after(msgs, Refusal::Invalid, format!("{e:#}")),
                    None,
                );
            }
        };
        let meta = self.slots(state, spec);
        let dir = self.dir.join(&job);
        match self.journal(&dir, start, &meta) {
            Ok(()) => {}
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                let message = format!("journaling the job: {e:#}");
                return (refused_after(msgs, Refusal::Other, message), None);
            }
        }
        if let Err(e) = (self.spawner)(self, &dir, held) {
            // Accepted all the same: the result says why it ended.
            say!("starting job {job}: {e:#}");
            let result = JobResult {
                failure: Some(FailureClass::System),
                exit_code: None,
                message: Some(format!("the node could not start the job: {e:#}")),
                output_len: journal::output_len(&dir),
                artifacts: Vec::new(),
                usage: None,
                events: Vec::new(),
                egress: None,
            };
            let _ = journal::write_json(&dir.join(journal::RESULT), &result);
        }
        state.jobs.insert(
            job.clone(),
            Track {
                result: journal::read_result(&dir),
                dir,
                meta,
                acked: 0,
                sent: 0,
                awaiting_ack: false,
                disowned: false,
                cleaning: None,
                told: None,
                egress_told: None,
                result_told: None,
                started: Instant::now(),
            },
        );
        say!("job {job}: GitLab job {gitlab_id} accepted");
        msgs.insert(
            0,
            NodeJobMsg::Job {
                job,
                state: RunState::Accepted,
            },
        );
        (msgs, None)
    }

    /// The bases the job `spec` names booted on its last run here, which an eviction for its own
    /// room keeps (see `image::remember_bases`).
    fn last_booted(&self, spec: &JobSpec) -> Vec<PathBuf> {
        let JobSpec::GitlabCi(job) = spec;
        crate::jobctx::JobCtx::usage_key_of(&env::job_response(job))
            .map(|key| crate::image::remembered_bases(&crate::jobctx::images_dir(&self.cfg), &key))
            .unwrap_or_default()
    }

    /// The lowest slots free among the jobs this node runs: overall, and within the project.
    fn slots(&self, state: &State, spec: &CiJob) -> Meta {
        let running = || state.jobs.values().filter(|t| t.result.is_none());
        let free = |used: Vec<u32>| (0u32..).find(|n| !used.contains(n)).unwrap_or(0);
        let slot = free(running().map(|t| t.meta.slot).collect());
        let project_slot = free(
            running()
                .filter(|t| t.meta.project_id == spec.job.project_id)
                .map(|t| t.meta.project_slot)
                .collect(),
        );
        meta_for(slot, project_slot, spec)
    }

    fn journal(&self, dir: &Path, start: &JobStart, meta: &Meta) -> Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        journal::write_json(&dir.join(journal::START), start)?;
        let JobSpec::GitlabCi(spec) = &start.spec;
        journal::write_json(&dir.join(env::JOB_RESPONSE), &env::job_response(spec))?;
        // Last: a dir with its meta is a job the hub was told about.
        journal::write_json(&dir.join(journal::META), meta)
    }

    /// Start the job's driver, detached, with the ledger entry it holds. The driver computes
    /// the job's executor environment from the journal itself.
    fn spawn(&self, dir: &Path, held: Option<crate::admit::Reservation>) -> Result<()> {
        // The spelling [`journal::live_driver`] finds the driver by.
        let dir = &dir
            .canonicalize()
            .with_context(|| format!("resolving {}", dir.display()))?;
        let mut cmd = self.detached(dir)?;
        cmd.args(["node", "job"]).arg(dir);
        let ledger = held.map(crate::admit::Reservation::into_file);
        let fd = ledger.as_ref().map(|file| file.as_raw_fd());
        if let Some(fd) = fd {
            cmd.arg("--ledger-fd").arg(fd.to_string());
        }
        // SAFETY: setsid and fcntl on a descriptor this process owns, between fork and exec,
        // where only async-signal-safe calls are made.
        unsafe {
            cmd.pre_exec(move || {
                // Its own session: no controlling terminal, no signal sent to the node's group.
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(fd) = fd
                    && libc::fcntl(fd, libc::F_SETFD, 0) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().context("starting the job's driver")?;
        // The driver holds the ledger entry now; this process's copy goes.
        drop(ledger);
        if let Err(e) = vk_fs::write_atomic(
            &dir.join(journal::PID),
            child.id().to_string().as_bytes(),
            0o600,
        ) {
            // The node reports the job failed: no driver may run it meanwhile.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        reap(child);
        Ok(())
    }

    /// `vk gitlab cleanup` of a job whose driver is gone, with the environment the driver
    /// gave it, bounded as the driver bounds it: the job's VM and executor dir go. `done` is
    /// raised once it has ended.
    fn clean_up(&self, dir: &Path, done: Arc<AtomicBool>) -> Result<()> {
        let env = env::of_journal(&self.cfg, dir)?;
        let mut cmd = self.detached(dir)?;
        cmd.args(["gitlab", "cleanup"]);
        env::apply(&mut cmd, &env);
        // SAFETY: setsid between fork and exec, async-signal-safe.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        let mut child = cmd.spawn().context("starting `vk gitlab cleanup`")?;
        std::thread::spawn(move || {
            wait_bounded(&mut child, driver::CLEANUP_TIMEOUT);
            done.store(true, Ordering::Release);
        });
        Ok(())
    }

    /// Run `f` with job driver and cleanup starts excluded and no cleanup still running.
    /// `f` re-execs the node, which would lose track of an active cleanup and its deadline.
    /// Return `None` without running `f` while a cleanup is active.
    pub fn quiesced<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let state = lock(&self.state);
        let cleaning = state.jobs.values().any(|t| {
            t.cleaning
                .as_ref()
                .is_some_and(|done| !done.load(Ordering::Acquire))
        });
        (!cleaning).then(f)
    }

    /// `vk` with this node's configuration, its output appended to the job's driver log.
    fn detached(&self, dir: &Path) -> Result<std::process::Command> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(dir.join(journal::DRIVER_LOG))
            .context("opening the driver log")?;
        let mut cmd = std::process::Command::new(crate::spawn::self_exe());
        if let Some(src) = &self.cfg.source {
            cmd.arg("--config").arg(src);
        }
        env::apply(&mut cmd, &[]);
        cmd.stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        Ok(cmd)
    }

    /// What the hub has yet to hear: lapsed leases, stages, running jobs' egress reports when
    /// `live_egress` (a session from [`vk_hub_proto::LIVE_EGRESS`]), output within the window,
    /// results. `quarantined` releases every reservation.
    pub fn poll(&self, now: Instant, quarantined: bool, live_egress: bool) -> Vec<NodeJobMsg> {
        let mut state = lock(&self.state);
        let mut msgs = Vec::new();
        let gone: Vec<(String, LeaseEnd)> = match quarantined {
            true => state
                .ledger
                .release_all()
                .into_iter()
                .map(|r| (r, LeaseEnd::Released))
                .collect(),
            false => state
                .ledger
                .expire(now)
                .into_iter()
                .map(|r| (r, LeaseEnd::Expired))
                .collect(),
        };
        for (reservation, why) in gone {
            msgs.push(NodeJobMsg::Lease {
                reservation,
                state: LeaseState::Gone { why },
            });
        }
        for (id, t) in &mut state.jobs {
            if t.result.is_none() {
                let result = journal::read_result(&t.dir).or_else(|| self.lost_driver(t, now));
                // Keep machine events in the daemon log beyond job-directory cleanup
                // so operators can find them across the fleet.
                for event in result.iter().flat_map(|r| &r.events) {
                    say!("job {id}: {event}");
                }
                t.result = result;
                if let Some(stage) = journal::read_stage(&t.dir)
                    && t.result.is_none()
                {
                    let told = Told {
                        activity: stage_activity(&t.dir, &stage),
                        stage,
                        // Once sized, the VM keeps its size: read it until it is known.
                        guest: t
                            .told
                            .as_ref()
                            .and_then(|told| told.guest)
                            .or_else(|| journal::read_guest(&t.dir)),
                    };
                    if t.told.as_ref() != Some(&told) {
                        t.told = Some(told.clone());
                        msgs.push(NodeJobMsg::Job {
                            job: id.clone(),
                            state: told.running(),
                        });
                    }
                }
            }
            if t.awaiting_ack && !t.disowned {
                continue;
            }
            if !t.disowned {
                if live_egress && t.result.is_none() {
                    msgs.extend(egress_news(id, t));
                }
                msgs.extend(output_chunks(id, t));
            }
            if let Some(result) = &t.result
                && (t.disowned || t.acked >= result.output_len)
                && t.result_told
                    .is_none_or(|at| now.duration_since(at) >= RESULT_REPEAT)
            {
                if t.result_told.is_none() {
                    msgs.push(NodeJobMsg::Job {
                        job: id.clone(),
                        state: RunState::Finished,
                    });
                }
                t.result_told = Some(now);
                msgs.push(NodeJobMsg::Result {
                    job: id.clone(),
                    result: result.clone(),
                });
            }
        }
        msgs
    }

    /// A result for a job whose driver is gone without writing one: the node or its host
    /// stopped under it. It is written, and so reported, once the node's cleanup of the
    /// job's VM and executor dir has ended, while the job's dir is still there for it.
    fn lost_driver(&self, t: &mut Track, now: Instant) -> Option<JobResult> {
        let Some(done) = &t.cleaning else {
            if now.duration_since(t.started) < DRIVER_START
                || journal::live_driver(&t.dir).is_some()
            {
                return None;
            }
            let done = Arc::new(AtomicBool::new(false));
            if let Err(e) = (self.cleaner)(self, &t.dir, done.clone()) {
                say!("cleaning up after job {}: {e:#}", t.dir.display());
                done.store(true, Ordering::Release);
            }
            t.cleaning = Some(done);
            return self.lost_driver(t, now);
        };
        if !done.load(Ordering::Acquire) {
            return None;
        }
        let result = JobResult {
            failure: Some(FailureClass::Interrupted),
            exit_code: None,
            message: Some("the job's driver ended without a result".into()),
            output_len: journal::output_len(&t.dir),
            artifacts: Vec::new(),
            usage: None,
            events: Vec::new(),
            // What it last journaled, as far as it went.
            egress: journal::read_egress(&t.dir).map(EgressReport::interrupted),
        };
        // Written before it is reported, so the next node to read this journal agrees; tried
        // again at the next poll when it cannot be.
        journal::write_json(&t.dir.join(journal::RESULT), &result).ok()?;
        // As the driver would have once its result was written: the cleanup no longer needs it.
        if let Err(e) = journal::forget_registry(&t.dir) {
            say!("dropping the registry token of {}: {e:#}", t.dir.display());
        }
        Some(result)
    }
}

/// Read job `dir`'s activity only during preparation: its supervisor may pull or build
/// during later stages without describing what those stages do.
fn stage_activity(dir: &Path, stage: &str) -> Option<vk_hub_proto::dispatch::Activity> {
    (stage == "prepare_executor")
        .then(|| journal::read_activity(dir))
        .flatten()
}

fn meta_for(slot: u32, project_slot: u32, spec: &CiJob) -> Meta {
    Meta {
        gitlab_id: spec.job.id,
        slot,
        project_slot,
        project_id: spec.job.project_id,
    }
}

/// Wait for `child` up to `limit`, then stop it: SIGTERM, then SIGKILL after
/// [`driver::KILL_GRACE`].
fn wait_bounded(child: &mut std::process::Child, limit: Duration) {
    let poll = |until: Instant, child: &mut std::process::Child| {
        while Instant::now() < until {
            if !matches!(child.try_wait(), Ok(None)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        false
    };
    if poll(Instant::now() + limit, child) {
        return;
    }
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: plain kill(2) on our own child, which has not been reaped.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    if !poll(Instant::now() + driver::KILL_GRACE, child) {
        // Already gone if this fails: nothing left to kill.
        let _ = child.kill();
    }
    let _ = child.wait();
}

/// Wait for `child` on a thread of its own, so it leaves no zombie behind.
fn reap(mut child: std::process::Child) {
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

/// The running job's egress report, when its driver has journaled one with a revision this
/// session has not told. Its journal file is read only when its stamp has changed.
fn egress_news(id: &str, t: &mut Track) -> Option<NodeJobMsg> {
    let stamp = journal::egress_stamp(&t.dir)?;
    if t.egress_told.is_some_and(|(read, _)| read == stamp) {
        return None;
    }
    let report = journal::read_egress(&t.dir)?;
    let told = t.egress_told.map_or(0, |(_, revision)| revision);
    t.egress_told = Some((stamp, told.max(report.revision)));
    (report.revision > told).then(|| NodeJobMsg::Egress {
        job: id.to_string(),
        report,
    })
}

/// The output past what was sent, within the window past the last ack.
fn output_chunks(id: &str, t: &mut Track) -> Vec<NodeJobMsg> {
    let len = journal::output_len(&t.dir);
    let until = len.min(t.acked.saturating_add(OUTPUT_WINDOW));
    if t.sent >= until {
        return Vec::new();
    }
    let Ok(mut file) = std::fs::File::open(t.dir.join(journal::OUTPUT)) else {
        return Vec::new();
    };
    let mut msgs = Vec::new();
    while t.sent < until {
        let want = usize::try_from(until - t.sent)
            .unwrap_or(usize::MAX)
            .min(MAX_OUTPUT_CHUNK);
        let mut buf = vec![0u8; want];
        let read = file
            .seek(SeekFrom::Start(t.sent))
            .and_then(|_| file.read(&mut buf));
        let n = match read {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        msgs.push(NodeJobMsg::Output {
            job: id.to_string(),
            offset: t.sent,
            data: vk_hub_proto::to_base64(buf.get(..n).unwrap_or_default()),
        });
        t.sent = t.sent.saturating_add(n as u64);
    }
    msgs
}

/// What to log of `reply` after the refusal `last`: why offers are refused once per change of
/// reason, not once per offer, as the hub offers again every few seconds while a reservation
/// waits.
fn refusal_change(
    last: &mut Option<(Refusal, Option<String>)>,
    reply: &OfferReply,
) -> Option<String> {
    let OfferReply::Refused { reason, message } = reply else {
        return last
            .take()
            .map(|_| "granting the hub's offers again".to_string());
    };
    let now = Some((*reason, message.clone()));
    if *last == now {
        return None;
    }
    *last = now;
    let why = match (reason, message) {
        (_, Some(m)) => m.as_str(),
        (Refusal::NotReady, None) => "the node takes no new work",
        (Refusal::Invalid, None) => "the offer is invalid",
        (Refusal::Memory, None) => "short of memory",
        (Refusal::Disk, None) => "short of disk",
        (Refusal::Cpus, None) => "short of CPUs",
        (Refusal::Policy, None) => "not allowed by the configuration",
        (Refusal::NoReservation, None) => "no such reservation",
        (Refusal::Ceiling, None) => "at the hub's ceiling",
        (Refusal::Runner, None) => "this host runs its own gitlab-runner",
        (Refusal::Concurrency, None) => "at its own max_concurrency",
        (Refusal::Other, None) => "for another reason",
    };
    Some(format!("refusing the hub's offers: {why}"))
}

/// The node's readiness for new work, from its steering state.
pub fn ready(state: vk_hub_proto::NodeState, acquiring: bool) -> bool {
    state == vk_hub_proto::NodeState::Ready && acquiring
}

/// A node's jobs for a test: admission against `budget_mib` in `node_dir`, and a driver that
/// writes its output and result at once.
#[cfg(test)]
pub fn for_test(node_dir: &Path, cfg: Config, budget_mib: Option<u64>) -> Arc<Jobs> {
    let limits = Limits {
        admit_dir: node_dir.join("admit"),
        jobs_dir: node_dir.join("vm-jobs"),
        reclaim: None,
        budget_mib,
        disk_admission: false,
        max_cpus: 8,
        cpu_budget: None,
    };
    Jobs::open_with(
        node_dir,
        Arc::new(cfg),
        limits,
        tests::fake_driver,
        tests::fake_cleanup,
    )
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use vk_hub_proto::dispatch::CancelMode;
    use vk_hub_proto::job::Envelope;

    pub fn fake_driver(
        _: &Jobs,
        dir: &Path,
        held: Option<crate::admit::Reservation>,
    ) -> Result<()> {
        drop(held);
        let meta = journal::read_meta(dir)?;
        let output = format!("$ make\nGitLab job {} done\n", meta.gitlab_id);
        std::fs::write(dir.join(journal::OUTPUT), &output)?;
        std::fs::write(dir.join(journal::STAGE), "step_script")?;
        let result = JobResult {
            failure: None,
            exit_code: None,
            message: None,
            output_len: output.len() as u64,
            artifacts: Vec::new(),
            usage: None,
            events: Vec::new(),
            egress: None,
        };
        journal::write_json(&dir.join(journal::RESULT), &result)
    }

    /// Marks the job's dir as cleaned up, and ends at once.
    pub fn fake_cleanup(_: &Jobs, dir: &Path, done: Arc<AtomicBool>) -> Result<()> {
        std::fs::write(dir.join("cleaned"), "")?;
        done.store(true, Ordering::Release);
        Ok(())
    }

    pub fn spec(id: u64) -> JobSpec {
        let mut job = CiJob::default();
        job.job.id = id;
        job.job.project_id = 12;
        job.job.project_path = "acme/web".into();
        job.token = "glcbt-secret".into();
        job.timeout_secs = 60;
        job.sources.repo_url = "https://gitlab.example.com/acme/web.git".into();
        JobSpec::GitlabCi(job)
    }

    pub fn hex(c: &str) -> String {
        c.repeat(32)
    }

    pub fn envelope(mem_mib: u64) -> Envelope {
        Envelope {
            mem_mib,
            cpus: 2,
            disk_bytes: 0,
        }
    }

    /// An empty directory of the test's own.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-node-jobs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn jobs(tag: &str, budget: Option<u64>) -> (Arc<Jobs>, PathBuf) {
        let dir = scratch(tag);
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        (for_test(&dir, cfg, budget), dir)
    }

    const OPEN: Intake = Intake {
        ready: true,
        ceiling: None,
        runner: false,
        limit: None,
    };

    const NOT_READY: Intake = Intake {
        ready: false,
        ..OPEN
    };

    fn start(job: &str, reservation: Option<String>, id: u64) -> HubJobMsg {
        HubJobMsg::Start(Box::new(JobStart {
            job: job.into(),
            reservation,
            envelope: envelope(4096),
            spec: spec(id),
            registry: None,
            egress: None,
        }))
    }

    #[test]
    fn a_refusal_is_logged_once_per_reason() {
        let mut last = None;
        let refused = |reason, message: &str| OfferReply::Refused {
            reason,
            message: Some(message.into()),
        };
        let disk = refused(Refusal::Other, "reading the free space of /x");
        assert_eq!(
            refusal_change(&mut last, &disk).as_deref(),
            Some("refusing the hub's offers: reading the free space of /x")
        );
        assert_eq!(refusal_change(&mut last, &disk), None, "the same again");
        assert!(refusal_change(&mut last, &refused(Refusal::Memory, "short")).is_some());
        let granted = OfferReply::Accepted { lease_secs: 90 };
        assert!(refusal_change(&mut last, &granted).is_some());
        assert_eq!(refusal_change(&mut last, &granted), None);
        assert!(refusal_change(&mut last, &refused(Refusal::Memory, "short")).is_some());
    }

    #[test]
    fn a_job_runs_on_its_reservation_and_reports_until_recorded() {
        let (jobs, dir) = jobs("flow", Some(8192));
        let now = Instant::now();
        let offer = HubJobMsg::Offer {
            reservation: hex("a"),
            envelope: envelope(6144),
            lease_secs: 90,
        };
        assert_eq!(
            jobs.handle(offer, OPEN, now),
            vec![NodeJobMsg::OfferReply {
                reservation: hex("a"),
                reply: OfferReply::Accepted { lease_secs: 90 }
            }]
        );
        let replies = jobs.handle(start(&hex("b"), Some(hex("a")), 4242), OPEN, now);
        assert_eq!(
            replies,
            vec![
                NodeJobMsg::Job {
                    job: hex("b"),
                    state: RunState::Accepted
                },
                NodeJobMsg::Lease {
                    reservation: hex("a"),
                    state: LeaseState::Gone {
                        why: LeaseEnd::Started
                    }
                },
            ]
        );
        // The journal holds the spec and the GitLab job's identity, without its token.
        let job_dir = dir.join("jobs").join(hex("b"));
        assert!(journal::read_start(&job_dir).is_ok());
        let response = std::fs::read_to_string(job_dir.join(env::JOB_RESPONSE)).unwrap();
        assert!(response.contains("4242") && !response.contains("glcbt"));
        // A redelivered start is answered from the journal, not run again: this driver has
        // already finished.
        let again = jobs.handle(start(&hex("b"), Some(hex("a")), 4242), OPEN, now);
        assert_eq!(
            again,
            vec![NodeJobMsg::Job {
                job: hex("b"),
                state: RunState::Finished
            }]
        );
        // Output first; the result only once every byte of it is acked.
        let msgs = jobs.poll(now, false, true);
        let Some(NodeJobMsg::Output {
            offset: 0, data, ..
        }) = msgs.iter().find(|m| matches!(m, NodeJobMsg::Output { .. }))
        else {
            panic!("no output in {msgs:?}");
        };
        let data = vk_hub_proto::from_base64(data).unwrap();
        assert_eq!(data, b"$ make\nGitLab job 4242 done\n");
        assert!(!msgs.iter().any(|m| matches!(m, NodeJobMsg::Result { .. })));
        jobs.handle(
            HubJobMsg::OutputAck {
                job: hex("b"),
                offset: data.len() as u64,
            },
            OPEN,
            now,
        );
        let msgs = jobs.poll(now, false, true);
        assert!(msgs.contains(&NodeJobMsg::Job {
            job: hex("b"),
            state: RunState::Finished
        }));
        assert!(msgs.iter().any(|m| matches!(m, NodeJobMsg::Result { .. })));
        // Repeated until recorded, not at once.
        assert!(jobs.poll(now, false, true).is_empty());
        assert!(
            jobs.poll(now + RESULT_REPEAT, false, true)
                .iter()
                .any(|m| matches!(m, NodeJobMsg::Result { .. }))
        );
        jobs.handle(HubJobMsg::Recorded { job: hex("b") }, OPEN, now);
        assert!(!job_dir.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_start_without_a_held_reservation_is_admitted_or_refused_at_once() {
        let (jobs, dir) = jobs("noresv", Some(2048));
        let now = Instant::now();
        let refused = jobs.handle(start(&hex("b"), Some(hex("a")), 1), OPEN, now);
        assert!(matches!(
            refused.as_slice(),
            [NodeJobMsg::Job {
                state: RunState::Refused {
                    reason: Refusal::NoReservation,
                    ..
                },
                ..
            }]
        ));
        assert!(!dir.join("jobs").join(hex("b")).exists());
        let not_ready = jobs.handle(start(&hex("c"), None, 2), NOT_READY, now);
        assert!(matches!(
            not_ready.as_slice(),
            [NodeJobMsg::Job {
                state: RunState::Refused {
                    reason: Refusal::NotReady,
                    ..
                },
                ..
            }]
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What a node's fake reclaimer was asked: each need, with the bases it was to keep.
    type Asked = Arc<Mutex<Vec<(u64, Vec<PathBuf>)>>>;

    /// A node whose job dirs' filesystem a granted claim leaves no room on, so any disk ask is
    /// short, with a fake reclaimer that records what it is asked and, where it `frees`, makes
    /// the room by letting that claim go, freeing a byte; otherwise it frees nothing.
    fn short_of_disk(tag: &str, frees: bool) -> (Arc<Jobs>, PathBuf, Asked) {
        let dir = scratch(tag);
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        let (admit_dir, jobs_dir) = (dir.join("admit"), dir.join("vm-jobs"));
        std::fs::create_dir_all(&jobs_dir).unwrap();
        // Alone on the filesystem a claim on all of it is granted.
        let whole = crate::admit::Ask {
            mem: None,
            disk: Some(crate::admit::DiskAsk {
                want: crate::usage::fs_space(&jobs_dir).unwrap().total,
                jobs: &jobs_dir,
                reclaim: None,
            }),
            cpus: None,
        };
        let blocker = crate::admit::try_acquire(&admit_dir, "blocker", &whole)
            .unwrap()
            .unwrap();
        let blocker = Mutex::new(Some(blocker));
        let asked: Asked = Arc::default();
        let reclaim: ledger::Reclaimer = {
            let (asked, admit_dir) = (asked.clone(), admit_dir.clone());
            Arc::new(move |need, keep: &[PathBuf]| {
                asked.lock().unwrap().push((need, keep.to_vec()));
                let freed = match frees.then(|| lock(&blocker).take()).flatten() {
                    Some(claim) => {
                        drop(claim);
                        crate::admit::release(&admit_dir, "blocker");
                        1
                    }
                    None => 0,
                };
                crate::admit::Reclaimed {
                    freed,
                    reach: Some(freed),
                }
            })
        };
        let limits = Limits {
            admit_dir,
            jobs_dir,
            reclaim: Some(reclaim),
            budget_mib: None,
            disk_admission: true,
            max_cpus: 8,
            cpu_budget: None,
        };
        let jobs = Jobs::open_with(&dir, Arc::new(cfg), limits, fake_driver, fake_cleanup);
        (jobs, dir, asked)
    }

    const DISK_ASK: Envelope = Envelope {
        mem_mib: 1024,
        cpus: 2,
        disk_bytes: 1 << 20,
    };

    fn disk_offer() -> HubJobMsg {
        HubJobMsg::Offer {
            reservation: hex("a"),
            envelope: DISK_ASK,
            lease_secs: 90,
        }
    }

    fn disk_start() -> HubJobMsg {
        HubJobMsg::Start(Box::new(JobStart {
            job: hex("b"),
            reservation: None,
            envelope: DISK_ASK,
            spec: spec(4242),
            registry: None,
            egress: None,
        }))
    }

    /// An offer short of disk that eviction covers is granted in the one reply, the reclaimer
    /// asked once for at least the ask and told to keep nothing.
    #[test]
    fn a_disk_short_offer_evicts_and_is_granted() {
        let (jobs, dir, asked) = short_of_disk("evict-offer", true);
        let replies = jobs.handle(disk_offer(), OPEN, Instant::now());
        assert!(
            matches!(
                replies.as_slice(),
                [NodeJobMsg::OfferReply {
                    reply: OfferReply::Accepted { .. },
                    ..
                }]
            ),
            "{replies:?}"
        );
        let asked = asked.lock().unwrap();
        assert!(
            matches!(asked.as_slice(), [(need, keep)] if *need >= DISK_ASK.disk_bytes && keep.is_empty()),
            "{asked:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// So is a job started without a live reservation, keeping the images its last run booted.
    #[test]
    fn a_disk_short_start_evicts_all_but_its_own_images() {
        let (jobs, dir, asked) = short_of_disk("evict-start", true);
        let JobSpec::GitlabCi(job) = spec(4242);
        let key = crate::jobctx::JobCtx::usage_key_of(&env::job_response(&job)).unwrap();
        let own = dir.join("build").join("own");
        crate::image::remember_bases(
            &crate::jobctx::images_dir(&jobs.cfg),
            &key,
            std::slice::from_ref(&own),
        );
        let msgs = jobs.handle(disk_start(), OPEN, Instant::now());
        assert!(
            matches!(
                msgs.first(),
                Some(NodeJobMsg::Job {
                    state: RunState::Accepted,
                    ..
                })
            ),
            "{msgs:?}"
        );
        let asked = asked.lock().unwrap();
        assert!(
            matches!(asked.as_slice(), [(_, keep)] if keep == std::slice::from_ref(&own)),
            "{asked:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An eviction that freed nothing is not tried again for a shortfall still beyond what it
    /// could have freed: the next offer is refused without asking.
    #[test]
    fn a_fruitless_eviction_is_not_repeated_at_once() {
        let (jobs, dir, asked) = short_of_disk("backoff", false);
        for _ in 0..2 {
            let replies = jobs.handle(disk_offer(), OPEN, Instant::now());
            assert!(
                matches!(
                    replies.as_slice(),
                    [NodeJobMsg::OfferReply {
                        reply: OfferReply::Refused {
                            reason: Refusal::Disk,
                            ..
                        },
                        ..
                    }]
                ),
                "{replies:?}"
            );
        }
        assert_eq!(asked.lock().unwrap().len(), 1);
        // A job started meanwhile keeps its own images, and backs off on its own.
        jobs.handle(disk_start(), OPEN, Instant::now());
        assert_eq!(asked.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A driver that has started and not finished.
    fn running_driver(_: &Jobs, _: &Path, held: Option<crate::admit::Reservation>) -> Result<()> {
        drop(held);
        Ok(())
    }

    /// A job's stage is told again when only what it does changes, and not when nothing does.
    #[test]
    fn a_change_of_activity_alone_is_told() {
        use vk_hub_proto::dispatch::Activity;
        let dir = scratch("activity");
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        let limits = Limits {
            admit_dir: dir.join("admit"),
            jobs_dir: dir.join("vm-jobs"),
            reclaim: None,
            budget_mib: None,
            disk_admission: false,
            max_cpus: 8,
            cpu_budget: None,
        };
        let jobs = Jobs::open_with(&dir, Arc::new(cfg), limits, running_driver, fake_cleanup);
        let now = Instant::now();
        jobs.handle(start(&hex("b"), None, 2), OPEN, now);
        let job_dir = dir.join("jobs").join(hex("b"));
        let told = || -> Vec<RunState> {
            jobs.poll(now, false, true)
                .into_iter()
                .filter_map(|m| match m {
                    NodeJobMsg::Job { state, .. } => Some(state),
                    _ => None,
                })
                .collect()
        };
        let preparing = |activity| RunState::Running {
            stage: "prepare_executor".into(),
            activity,
            guest: None,
        };
        std::fs::write(job_dir.join(journal::STAGE), "prepare_executor").unwrap();
        assert_eq!(told(), [preparing(None)]);
        let building = Activity::Building {
            image: "img".into(),
        };
        journal::write_json(&job_dir.join(journal::ACTIVITY), &building).unwrap();
        assert_eq!(told(), [preparing(Some(building.clone()))]);
        assert_eq!(told(), []);
        std::fs::remove_file(job_dir.join(journal::ACTIVITY)).unwrap();
        assert_eq!(told(), [preparing(None)]);
        // Past preparing, what the job's supervisor says, starting a service, is not the stage's.
        std::fs::write(job_dir.join(journal::STAGE), "step_script").unwrap();
        journal::write_json(&job_dir.join(journal::ACTIVITY), &building).unwrap();
        let mut scripting = RunState::Running {
            stage: "step_script".into(),
            activity: None,
            guest: None,
        };
        assert_eq!(told(), std::slice::from_ref(&scripting));
        // Report the prepared VM's size once, and include it in held stages.
        let size = vk_hub_proto::dispatch::GuestSize {
            cpus: 4,
            mem_mib: 8192,
        };
        journal::write_json(&job_dir.join(journal::GUEST), &size).unwrap();
        if let RunState::Running { guest, .. } = &mut scripting {
            *guest = Some(size);
        }
        assert_eq!(told(), std::slice::from_ref(&scripting));
        assert_eq!(told(), []);
        let NodeJobMsg::Held(held) = jobs.held(now) else {
            panic!("not held");
        };
        assert_eq!(held.jobs[0].state, scripting);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// At the hub's ceiling, a node refuses new reservations and jobs not on one, counting
    /// both; it still renews what it holds and starts jobs on it. Lowering the ceiling stops
    /// nothing running, and a job ending makes room again.
    #[test]
    fn the_hubs_ceiling_caps_placed_jobs_and_reservations() {
        let dir = scratch("ceiling");
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        let limits = Limits {
            admit_dir: dir.join("admit"),
            jobs_dir: dir.join("vm-jobs"),
            reclaim: None,
            budget_mib: None,
            disk_admission: false,
            max_cpus: 8,
            cpu_budget: None,
        };
        let jobs = Jobs::open_with(&dir, Arc::new(cfg), limits, running_driver, fake_cleanup);
        let now = Instant::now();
        let at = |ceiling| Intake {
            ceiling: Some(ceiling),
            ..OPEN
        };
        let offer = |id: &str| HubJobMsg::Offer {
            reservation: hex(id),
            envelope: envelope(1024),
            lease_secs: 90,
        };
        let granted = |msgs: Vec<NodeJobMsg>| {
            matches!(
                msgs.as_slice(),
                [NodeJobMsg::OfferReply {
                    reply: OfferReply::Accepted { .. },
                    ..
                }]
            )
        };
        let refused_at_ceiling = |msgs: &[NodeJobMsg]| {
            matches!(
                msgs,
                [NodeJobMsg::OfferReply {
                    reply: OfferReply::Refused {
                        reason: Refusal::Ceiling,
                        ..
                    },
                    ..
                }] | [NodeJobMsg::Job {
                    state: RunState::Refused {
                        reason: Refusal::Ceiling,
                        ..
                    },
                    ..
                }]
            )
        };
        assert!(granted(jobs.handle(offer("a"), at(2), now)));
        let msgs = jobs.handle(start(&hex("b"), None, 2), at(2), now);
        assert!(
            matches!(
                msgs.as_slice(),
                [NodeJobMsg::Job {
                    state: RunState::Accepted,
                    ..
                }]
            ),
            "{msgs:?}"
        );
        // A reservation and a job: full.
        let msgs = jobs.handle(offer("c"), at(2), now);
        assert!(refused_at_ceiling(&msgs), "{msgs:?}");
        let msgs = jobs.handle(start(&hex("e"), None, 5), at(2), now);
        assert!(refused_at_ceiling(&msgs), "{msgs:?}");
        assert!(!dir.join("jobs").join(hex("e")).exists());
        // What it holds is renewed and started on all the same.
        assert!(granted(jobs.handle(offer("a"), at(2), now)));
        let msgs = jobs.handle(start(&hex("d"), Some(hex("a")), 4), at(2), now);
        assert!(
            matches!(
                msgs.first(),
                Some(NodeJobMsg::Job {
                    state: RunState::Accepted,
                    ..
                })
            ),
            "{msgs:?}"
        );
        let msgs = jobs.handle(offer("c"), at(2), now);
        assert!(refused_at_ceiling(&msgs), "{msgs:?}");
        // Lowered under them, both jobs carry on: nothing is canceled.
        let msgs = jobs.handle(offer("c"), at(1), now);
        assert!(refused_at_ceiling(&msgs), "{msgs:?}");
        let NodeJobMsg::Held(held) = jobs.held(now) else {
            panic!("not held");
        };
        assert_eq!(held.jobs.len(), 2);
        assert!(held.jobs.iter().all(|j| !j.finished));
        for job in ["b", "d"] {
            assert!(
                !dir.join("jobs")
                    .join(hex(job))
                    .join(journal::CANCEL)
                    .exists()
            );
        }
        // One ends: room for one more under 2, none under 1.
        let ended = dir.join("jobs").join(hex("b"));
        journal::write_json(&ended.join(journal::RESULT), &interrupted()).unwrap();
        jobs.poll(now, false, true);
        let msgs = jobs.handle(offer("c"), at(1), now);
        assert!(refused_at_ceiling(&msgs), "{msgs:?}");
        assert!(granted(jobs.handle(offer("c"), at(2), now)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A host running its own gitlab-runner refuses every new reservation and job not on one,
    /// whatever else would let it take them; a reservation it already holds is renewed.
    #[test]
    fn a_host_running_its_own_runner_refuses_placed_work() {
        let (jobs, dir) = jobs("runner", None);
        let now = Instant::now();
        let runner = Intake {
            runner: true,
            ..OPEN
        };
        let offer = |id: &str| HubJobMsg::Offer {
            reservation: hex(id),
            envelope: envelope(1),
            lease_secs: 90,
        };
        assert!(matches!(
            jobs.handle(offer("a"), OPEN, now).as_slice(),
            [NodeJobMsg::OfferReply {
                reply: OfferReply::Accepted { .. },
                ..
            }]
        ));
        for intake in [
            runner,
            Intake {
                ready: false,
                ..runner
            },
        ] {
            let msgs = jobs.handle(offer("c"), intake, now);
            let [
                NodeJobMsg::OfferReply {
                    reply:
                        OfferReply::Refused {
                            reason: Refusal::Runner,
                            message: Some(why),
                        },
                    ..
                },
            ] = msgs.as_slice()
            else {
                panic!("{msgs:?}");
            };
            assert!(why.contains("gitlab-runner"), "{why}");
            let msgs = jobs.handle(start(&hex("b"), None, 2), intake, now);
            assert!(
                matches!(
                    msgs.as_slice(),
                    [NodeJobMsg::Job {
                        state: RunState::Refused {
                            reason: Refusal::Runner,
                            ..
                        },
                        ..
                    }]
                ),
                "{msgs:?}"
            );
            assert!(!dir.join("jobs").join(hex("b")).exists());
        }
        assert!(matches!(
            jobs.handle(offer("a"), runner, now).as_slice(),
            [NodeJobMsg::OfferReply {
                reply: OfferReply::Accepted { .. },
                ..
            }]
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The smaller of the node's limit and the hub's ceiling caps placed work. Refusals name
    /// that limit, with the hub's ceiling winning ties.
    #[test]
    fn the_nodes_own_limit_caps_placed_work_with_the_hubs_ceiling() {
        let (jobs, dir) = jobs("limit", None);
        let now = Instant::now();
        let at = |ceiling, limit| Intake {
            ceiling,
            limit,
            ..OPEN
        };
        let offer = |id: &str, intake| {
            let msgs = jobs.handle(
                HubJobMsg::Offer {
                    reservation: hex(id),
                    envelope: envelope(1),
                    lease_secs: 90,
                },
                intake,
                now,
            );
            match msgs.as_slice() {
                [NodeJobMsg::OfferReply { reply, .. }] => reply.clone(),
                _ => panic!("{msgs:?}"),
            }
        };
        let refused = |reply: OfferReply| match reply {
            OfferReply::Refused { reason, message } => (reason, message.unwrap_or_default()),
            OfferReply::Accepted { .. } => panic!("granted"),
        };
        assert!(matches!(
            offer("a", at(None, Some(1))),
            OfferReply::Accepted { .. }
        ));
        let (reason, why) = refused(offer("c", at(None, Some(1))));
        assert_eq!(reason, Refusal::Concurrency);
        assert!(why.contains("max_concurrency = 1"), "{why}");
        assert_eq!(
            refused(offer("c", at(Some(3), Some(1)))).0,
            Refusal::Concurrency
        );
        assert_eq!(
            refused(offer("c", at(Some(1), Some(1)))).0,
            Refusal::Ceiling
        );
        assert_eq!(
            refused(offer("c", at(Some(1), Some(2)))).0,
            Refusal::Ceiling
        );
        // At the limit, held reservations can still be renewed and started;
        // starts without a reservation are refused.
        assert!(matches!(
            offer("a", at(None, Some(1))),
            OfferReply::Accepted { .. }
        ));
        let msgs = jobs.handle(start(&hex("b"), None, 2), at(None, Some(1)), now);
        assert!(
            matches!(
                msgs.as_slice(),
                [NodeJobMsg::Job {
                    state: RunState::Refused {
                        reason: Refusal::Concurrency,
                        ..
                    },
                    ..
                }]
            ),
            "{msgs:?}"
        );
        let msgs = jobs.handle(start(&hex("d"), Some(hex("a")), 4), at(None, Some(1)), now);
        assert!(
            matches!(
                msgs.first(),
                Some(NodeJobMsg::Job {
                    state: RunState::Accepted,
                    ..
                })
            ),
            "{msgs:?}"
        );
        // Below both, it takes more.
        assert!(matches!(
            offer("c", at(Some(3), Some(2))),
            OfferReply::Accepted { .. }
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_reconnect_resends_from_the_hubs_ack_and_leases_lapse() {
        let (jobs, dir) = jobs("reconnect", None);
        let now = Instant::now();
        jobs.handle(
            HubJobMsg::Offer {
                reservation: hex("a"),
                envelope: envelope(1),
                lease_secs: 5,
            },
            OPEN,
            now,
        );
        jobs.handle(start(&hex("b"), None, 7), OPEN, now);
        assert!(!jobs.poll(now, false, true).is_empty());
        // A new session: held lists both, and output waits for the hub's offset.
        let NodeJobMsg::Held(held) = jobs.held(now) else {
            panic!("not held");
        };
        assert_eq!(held.reservations.len(), 1);
        assert_eq!(held.jobs.len(), 1);
        assert!(held.jobs[0].finished);
        let lapsed = jobs.poll(now + Duration::from_secs(5), false, true);
        assert_eq!(
            lapsed,
            vec![NodeJobMsg::Lease {
                reservation: hex("a"),
                state: LeaseState::Gone {
                    why: LeaseEnd::Expired
                }
            }]
        );
        jobs.handle(
            HubJobMsg::OutputAck {
                job: hex("b"),
                offset: 2,
            },
            OPEN,
            now,
        );
        let msgs = jobs.poll(now, false, true);
        assert!(matches!(
            msgs.first(),
            Some(NodeJobMsg::Output { offset: 2, .. })
        ));
        // A cancel of a finished job changes nothing; one of an unknown job is refused.
        assert!(
            jobs.handle(
                HubJobMsg::Cancel {
                    job: hex("b"),
                    mode: CancelMode::Immediate
                },
                OPEN,
                now
            )
            .is_empty()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_start_refused_after_its_reservation_was_taken_releases_it() {
        let (jobs, dir) = jobs("refused-taken", Some(8192));
        let now = Instant::now();
        jobs.handle(
            HubJobMsg::Offer {
                reservation: hex("a"),
                envelope: envelope(1024),
                lease_secs: 90,
            },
            OPEN,
            now,
        );
        // Another holder has the GitLab job's ledger name: the reservation cannot become it.
        let ask = crate::admit::Ask {
            mem: Some(crate::admit::MemAsk {
                want_mib: 1024,
                budget_mib: 8192,
            }),
            disk: None,
            cpus: None,
        };
        let _other = crate::admit::try_acquire(&dir.join("admit"), "4242", &ask)
            .unwrap()
            .unwrap();
        let replies = jobs.handle(start(&hex("b"), Some(hex("a")), 4242), OPEN, now);
        assert!(
            matches!(
                replies.as_slice(),
                [
                    NodeJobMsg::Job {
                        state: RunState::Refused { .. },
                        ..
                    },
                    NodeJobMsg::Lease {
                        state: LeaseState::Gone {
                            why: LeaseEnd::Released
                        },
                        ..
                    },
                ]
            ),
            "{replies:?}"
        );
        assert!(!dir.join("jobs").join(hex("b")).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_node_side_cleanup_is_stopped_at_its_bound() {
        let mut child =
            crate::testchild::Kept::spawn(std::process::Command::new("sleep").arg("30"));
        wait_bounded(&mut child, Duration::from_millis(200));
        let status = child.try_wait().unwrap().expect("reaped");
        // Stopped at the bound, not left to finish its 30s.
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
    }

    /// A job journaled with its meta, as the session leaves one, and the dir it is in.
    fn journaled(dir: &Path, job: &str, id: u64) -> PathBuf {
        let job_dir = dir.join("jobs").join(job);
        std::fs::create_dir_all(&job_dir).unwrap();
        let HubJobMsg::Start(start) = start(job, None, id) else {
            unreachable!()
        };
        journal::write_json(&job_dir.join(journal::START), &*start).unwrap();
        journal::write_json(&job_dir.join(journal::META), &meta_for(0, 0, &spec_job(id))).unwrap();
        job_dir
    }

    /// The jobs of `dir`, as a restarted node opens them.
    fn reopen(dir: &Path) -> Arc<Jobs> {
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        for_test(dir, cfg, None)
    }

    fn spec_job(id: u64) -> CiJob {
        let JobSpec::GitlabCi(job) = spec(id);
        job
    }

    fn interrupted() -> JobResult {
        JobResult {
            failure: Some(FailureClass::Interrupted),
            exit_code: None,
            message: None,
            output_len: 0,
            artifacts: Vec::new(),
            usage: None,
            events: Vec::new(),
            egress: None,
        }
    }

    #[test]
    fn a_restarted_node_finds_its_journaled_jobs() {
        let (_, dir) = jobs("open", None);
        // Taken down before it was accepted: no meta, never heard of by the hub.
        let unaccepted = dir.join("jobs").join(hex("a"));
        std::fs::create_dir_all(&unaccepted).unwrap();
        std::fs::write(unaccepted.join(journal::START), "{}").unwrap();
        let finished = journaled(&dir, &hex("b"), 2);
        journal::write_json(&finished.join(journal::RESULT), &interrupted()).unwrap();
        journaled(&dir, &hex("c"), 3);
        let jobs = reopen(&dir);
        assert!(!unaccepted.exists());
        let NodeJobMsg::Held(held) = jobs.held(Instant::now()) else {
            panic!("not held");
        };
        let state = |id: &str| {
            held.jobs
                .iter()
                .find(|j| j.job == id)
                .map(|j| (j.finished, j.state.clone()))
        };
        assert_eq!(state(&hex("a")), None);
        assert_eq!(state(&hex("b")), Some((true, RunState::Finished)));
        assert_eq!(state(&hex("c")), Some((false, RunState::Accepted)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_job_whose_driver_is_gone_ends_interrupted_and_is_cleaned_up() {
        let (_, dir) = jobs("lost", None);
        let job_dir = journaled(&dir, &hex("b"), 2);
        let jobs = reopen(&dir);
        let now = Instant::now();
        jobs.held(now);
        jobs.handle(
            HubJobMsg::OutputAck {
                job: hex("b"),
                offset: 0,
            },
            OPEN,
            now,
        );
        // A driver still starting has the benefit of the doubt.
        assert!(jobs.poll(now, false, true).is_empty());
        assert!(!job_dir.join("cleaned").exists());
        let msgs = jobs.poll(now + DRIVER_START, false, true);
        let Some(NodeJobMsg::Result { result, .. }) =
            msgs.iter().find(|m| matches!(m, NodeJobMsg::Result { .. }))
        else {
            panic!("no result in {msgs:?}");
        };
        assert_eq!(result.failure, Some(FailureClass::Interrupted));
        assert_eq!(journal::read_result(&job_dir).as_ref(), Some(result));
        assert!(job_dir.join("cleaned").exists(), "cleaned up");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A running job's egress report goes to a hub that reads it each time its driver journals
    /// a newer revision, and again after a reconnect; a lost driver's result carries the last,
    /// as far as it went.
    #[test]
    fn a_running_job_s_egress_report_is_sent_as_it_grows() {
        use vk_hub_proto::egress::{EgressCoverage, EgressPhase, EgressPhaseReport};
        let (_, dir) = jobs("live-egress", None);
        let job_dir = journaled(&dir, &hex("b"), 2);
        let journal_egress = |revision| {
            let report = EgressReport {
                revision,
                phases: vec![EgressPhaseReport {
                    phase: EgressPhase::Run,
                    coverage: EgressCoverage::Complete,
                    omitted: Default::default(),
                    sent_bytes: None,
                    received_bytes: None,
                    caps: None,
                }],
                ..EgressReport::default()
            };
            journal::write_json(&job_dir.join(journal::LIVE_EGRESS), &report).unwrap();
        };
        journal_egress(1);
        let jobs = reopen(&dir);
        let now = Instant::now();
        let reconnect = || {
            jobs.held(now);
            jobs.handle(
                HubJobMsg::OutputAck {
                    job: hex("b"),
                    offset: 0,
                },
                OPEN,
                now,
            );
        };
        let told = |msgs: Vec<NodeJobMsg>| -> Vec<u64> {
            msgs.into_iter()
                .filter_map(|m| match m {
                    NodeJobMsg::Egress { report, .. } => Some(report.revision),
                    _ => None,
                })
                .collect()
        };
        reconnect();
        assert_eq!(
            told(jobs.poll(now, false, false)),
            [0u64; 0],
            "an older hub"
        );
        assert_eq!(told(jobs.poll(now, false, true)), [1]);
        assert_eq!(told(jobs.poll(now, false, true)), [0u64; 0]);
        journal_egress(1);
        assert_eq!(
            told(jobs.poll(now, false, true)),
            [0u64; 0],
            "no newer revision"
        );
        journal_egress(2);
        assert_eq!(told(jobs.poll(now, false, true)), [2]);
        reconnect();
        assert_eq!(
            told(jobs.poll(now, false, true)),
            [2],
            "again after a reconnect"
        );
        let msgs = jobs.poll(now + DRIVER_START, false, true);
        let Some(NodeJobMsg::Result { result, .. }) =
            msgs.iter().find(|m| matches!(m, NodeJobMsg::Result { .. }))
        else {
            panic!("no result in {msgs:?}");
        };
        let egress = result.egress.as_ref().unwrap();
        assert_eq!(egress.revision, 3);
        assert_eq!(egress.phases[0].coverage, EgressCoverage::Partial);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The flag of the one cleanup [`slow_cleanup`] has started.
    static SLOW_CLEANUP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

    fn slow_cleanup(_: &Jobs, _: &Path, done: Arc<AtomicBool>) -> Result<()> {
        *lock(&SLOW_CLEANUP) = Some(done);
        Ok(())
    }

    #[test]
    fn a_lost_drivers_result_waits_for_the_nodes_cleanup() {
        let (_, dir) = jobs("lost-slow", None);
        let job_dir = journaled(&dir, &hex("b"), 2);
        let mut start = journal::read_start(&job_dir).unwrap();
        start.registry = Some(vk_hub_proto::dispatch::JobRegistry {
            registry_id: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
            token: "vkt_x.y".into(),
            expires_at: u64::MAX,
            grants: Vec::new(),
            cache_repo: None,
            pipeline_prefix: None,
            areas: vec![],
            build_prefix: None,
            media: None,
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        });
        journal::write_json(&job_dir.join(journal::START), &start).unwrap();
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", dir.display().to_string())).unwrap();
        let limits = Limits {
            admit_dir: dir.join("admit"),
            jobs_dir: dir.join("vm-jobs"),
            reclaim: None,
            budget_mib: None,
            disk_admission: false,
            max_cpus: 8,
            cpu_budget: None,
        };
        let jobs = Jobs::open_with(&dir, Arc::new(cfg), limits, fake_driver, slow_cleanup);
        let now = Instant::now();
        jobs.held(now);
        jobs.handle(
            HubJobMsg::OutputAck {
                job: hex("b"),
                offset: 0,
            },
            OPEN,
            now,
        );
        let later = now + DRIVER_START;
        assert!(jobs.poll(later, false, true).is_empty(), "cleaning up");
        assert!(jobs.poll(later, false, true).is_empty(), "still");
        assert!(journal::read_result(&job_dir).is_none());
        let token = |dir: &Path| journal::read_start(dir).unwrap().registry.is_some();
        assert!(token(&job_dir), "the cleanup still has the job's token");
        let done = lock(&SLOW_CLEANUP).take().expect("one cleanup started");
        done.store(true, Ordering::Release);
        let msgs = jobs.poll(later, false, true);
        assert!(
            msgs.iter().any(|m| matches!(m, NodeJobMsg::Result { .. })),
            "{msgs:?}"
        );
        assert!(journal::read_result(&job_dir).is_some());
        assert!(!token(&job_dir), "the token is gone with the result");
        assert!(lock(&SLOW_CLEANUP).is_none(), "started once");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_cancel_reaches_the_driver_through_the_journal() {
        let (_, dir) = jobs("cancel", None);
        let job_dir = journaled(&dir, &hex("b"), 2);
        let jobs = reopen(&dir);
        let now = Instant::now();
        jobs.held(now);
        jobs.handle(
            HubJobMsg::OutputAck {
                job: hex("b"),
                offset: 0,
            },
            OPEN,
            now,
        );
        let cancel = |mode| {
            jobs.handle(
                HubJobMsg::Cancel {
                    job: hex("b"),
                    mode,
                },
                OPEN,
                now,
            )
        };
        assert!(cancel(CancelMode::Graceful).is_empty());
        assert_eq!(journal::read_cancel(&job_dir), Some(CancelMode::Graceful));
        assert!(cancel(CancelMode::Immediate).is_empty());
        assert_eq!(journal::read_cancel(&job_dir), Some(CancelMode::Immediate));
        let unknown = jobs.handle(
            HubJobMsg::Cancel {
                job: hex("c"),
                mode: CancelMode::Immediate,
            },
            OPEN,
            now,
        );
        assert!(matches!(
            unknown.as_slice(),
            [NodeJobMsg::Job {
                state: RunState::Refused {
                    reason: Refusal::Invalid,
                    ..
                },
                ..
            }]
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_job_the_hub_disowns_reports_its_result_and_goes() {
        let (_, dir) = jobs("disowned", None);
        let job_dir = journaled(&dir, &hex("b"), 2);
        std::fs::write(job_dir.join(journal::OUTPUT), "some output").unwrap();
        let jobs = reopen(&dir);
        let now = Instant::now();
        jobs.held(now);
        // The hub does not know the job: a cancel, no ack.
        assert!(
            jobs.handle(
                HubJobMsg::Cancel {
                    job: hex("b"),
                    mode: CancelMode::Immediate
                },
                OPEN,
                now
            )
            .is_empty()
        );
        assert_eq!(journal::read_cancel(&job_dir), Some(CancelMode::Immediate));
        // Nothing until the driver ends, and never its output.
        assert!(jobs.poll(now, false, true).is_empty());
        journal::write_json(&job_dir.join(journal::RESULT), &interrupted()).unwrap();
        let msgs = jobs.poll(now, false, true);
        assert!(!msgs.iter().any(|m| matches!(m, NodeJobMsg::Output { .. })));
        assert!(msgs.iter().any(|m| matches!(m, NodeJobMsg::Result { .. })));
        jobs.handle(HubJobMsg::Recorded { job: hex("b") }, OPEN, now);
        assert!(!job_dir.exists());
        let NodeJobMsg::Held(held) = jobs.held(now) else {
            panic!("not held");
        };
        assert!(held.jobs.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
