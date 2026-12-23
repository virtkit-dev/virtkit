//! Updating the relay to a `vk-gitlab` release its hub holds, on trial, when `[hub] allow`
//! lists `update`, through [`vk_peer::trial`]:
//!
//! 1. the release is downloaded from the hub under the relay's signature into
//!    `<state_dir>/hub/releases/<sha256>`, checked against the command's digest and size, its
//!    signature against `[hub] release_keys`, and its `--version` against the command's;
//! 2. the running binary is kept beside it, by its own sha256, to go back to;
//! 3. the runners stop asking GitLab for jobs, and the requests out end — a job GitLab hands
//!    to a request is recorded in its runner's state file before the request counts as ended;
//! 4. the relay records a trial and executes the release in its place, `alarm(2)` armed past
//!    the trial's deadline. Its jobs go on: the release resumes them from the state files, as
//!    after any restart, and their logs pick up where GitLab acknowledged them;
//! 5. the release, once it is in session with the hub, records that it passed, then installs
//!    itself over the installed binary's path, by rename, and reports the update done; a relay
//!    stopped in between finishes the install on its next start.
//!
//! Until confirmation, `vk-gitlab run` starts the unchanged installed binary, whether invoked
//! by a person or a supervisor after a crash or hang. It counts the attempt and retries
//! ([`on_start`]), or takes the relay back and reports rollback after
//! [`MAX_ATTEMPTS`](vk_peer::trial::MAX_ATTEMPTS) or the deadline. `run` needs a restarting
//! supervisor: the alarm ends a release that cannot reach the hub, but does not restart the
//! relay.
//!
//! A relay stopping on SIGTERM or SIGINT takes no update, and one that starts stopping during
//! an update stops rather than executing the release.
//!
//! The hub's runner commands go through here too ([`crate::runners`]), journaled the same way,
//! without the token.
//!
//! The commands, their outcomes and the trial are kept in `<state_dir>/hub/update.json`,
//! written whole, so a command redelivered after a reconnect is answered with its outcome
//! rather than run twice. The installed binary is the one `run` last started from outside
//! `<state_dir>/hub/`: a confirmed release goes on running from `releases/`, and the next
//! update still replaces the installed path.

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use vk_fs::Dir;
use vk_hub_proto::gitlab::{Command, Operation, RunnerFailure};
use vk_hub_proto::{CommandAck, Outcome, UpdatePhase, UpdateProgress};
use vk_peer::trial::{self, Asked, Event, Keeper, Ledger, TRIAL_WINDOW, Trial};
use vk_peer::update::{Binary, exec};

pub use vk_peer::trial::{Start, note_signals};

use crate::config::HubConfig;
use crate::poll::ShutdownHandle;
use crate::relay::Relay;
use crate::runners::Runners;
use crate::session::Status;

/// How long the job requests out to GitLab may take to end. Past it the release is executed
/// all the same, as a restart would: a job GitLab hands to a request cut short is lost to
/// GitLab's stuck-job timeout.
const REQUESTS_WAIT: Duration = Duration::from_secs(10 * 60);

const STATE_FILE: &str = "update.json";

/// The most commands the journal keeps; past it, the oldest settled ones go.
const JOURNAL_MAX: usize = 64;

/// A command as the relay journaled it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub op: Operation,
    pub expires_at: u64,
    pub outcome: Outcome,
    /// The outcome the hub said it stored; the ack is repeated until it matches.
    #[serde(default)]
    pub recorded: Option<Outcome>,
}

/// What the relay keeps of its hub's commands across restarts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Persisted {
    /// The hub and relay ID these were asked under; a new enrollment forgets them.
    #[serde(default)]
    pub issuer: Option<(String, String)>,
    #[serde(default)]
    pub journal: Vec<Entry>,
    #[serde(default)]
    pub trial: Option<Trial>,
    #[serde(default)]
    pub update: Option<UpdateProgress>,
    /// The installed `vk-gitlab` an update replaces.
    #[serde(default)]
    pub installed: Option<PathBuf>,
}

fn open_dir(dir: &Path) -> Result<Dir> {
    Dir::open(dir).with_context(|| format!("opening {}", dir.display()))
}

impl Ledger for Persisted {
    const PROGRAM: &'static str = "vk-gitlab";
    const PEER: &'static str = "relay";
    const SUBCOMMAND: &'static str = "run";
    const STATE_FILE: &'static str = STATE_FILE;

    /// The state in `dir`, empty when there is none.
    fn load(dir: &Dir) -> Result<Self> {
        let at = dir.at(STATE_FILE);
        match vk_peer::net::read_at(&at) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("parsing {at}")),
            Err(e) if vk_peer::net::is_not_found(&e) => Ok(Persisted::default()),
            Err(e) => Err(e),
        }
    }

    /// Write it whole, private, and its directory synced: a trial confirmed must be found so
    /// after a crash, before the release is installed.
    fn save(&self, dir: &Dir) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("encoding the update state")?;
        vk_fs::write_atomic_durable_in(dir.as_fd(), STATE_FILE.as_ref(), &bytes, 0o600)
            .with_context(|| format!("writing {}", dir.at(STATE_FILE)))
    }

    fn trial(&mut self) -> &mut Option<Trial> {
        &mut self.trial
    }

    fn set_progress(&mut self, progress: UpdateProgress) {
        self.update = Some(progress);
    }

    fn set_outcome(&mut self, id: &str, outcome: Outcome) {
        if let Some(e) = self.journal.iter_mut().find(|e| e.id == id) {
            e.outcome = outcome;
        }
    }

    fn log(event: Event<'_>) {
        match event {
            Event::Unreadable(e) => {
                log::error!(error = format!("{e:#}").as_str(); "Reading the update state failed; running on")
            }
            Event::Unwritable(e) => {
                log::error!(error = format!("{e:#}").as_str(); "Writing the update state failed")
            }
            Event::Starting { version, attempt } => {
                log::warn!(version, attempt; "Starting vk-gitlab on trial")
            }
            Event::RolledBack { version, why } => {
                log::error!(version, error = why; "Update rolled back")
            }
            Event::ConfirmFailed(e) => {
                log::error!(error = format!("{e:#}").as_str(); "Confirming the update failed")
            }
            Event::Installed { version, path } => {
                log::info!(version, path = path.display().to_string().as_str(); "vk-gitlab installed")
            }
            Event::InstallFailed(e) => {
                log::error!(error = format!("{e:#}").as_str(); "Installing the update failed")
            }
            Event::RunInstalledFailed(e) => {
                log::error!(error = format!("{e:#}").as_str(); "Starting the installed release failed; running on")
            }
        }
    }
}

impl Persisted {
    /// Forget what another hub or enrollment asked.
    fn adopt_issuer(&mut self, hub: &str, id: &str) -> bool {
        let issuer = (hub.to_string(), id.to_string());
        if self.issuer.as_ref() == Some(&issuer) {
            return false;
        }
        *self = Persisted {
            issuer: Some(issuer),
            installed: self.installed.take(),
            ..Persisted::default()
        };
        true
    }

    /// The journaled entry for command `id`.
    pub fn entry(&self, id: &str) -> Option<&Entry> {
        self.journal.iter().find(|e| e.id == id)
    }

    /// Journal a command with its first outcome, at `now`, dropping the oldest ended entries
    /// past [`JOURNAL_MAX`]: those the hub stored, and the expired ones it did not, which a
    /// hub sending them again gets refused as expired.
    fn journal(&mut self, id: &str, op: Operation, expires_at: u64, outcome: Outcome, now: u64) {
        self.journal.push(Entry {
            id: id.to_string(),
            op,
            expires_at,
            outcome,
            recorded: None,
        });
        while self.journal.len() > JOURNAL_MAX {
            let settled = self.journal.iter().position(|e| {
                e.outcome != Outcome::Accepted
                    && (e.recorded.as_ref() == Some(&e.outcome) || e.expires_at <= now)
            });
            match settled {
                Some(i) => {
                    self.journal.remove(i);
                }
                None => break,
            }
        }
    }

    /// The acks the hub has not stored yet.
    fn unrecorded(&self) -> Vec<CommandAck> {
        self.journal
            .iter()
            .filter(|e| e.recorded.as_ref() != Some(&e.outcome))
            .map(|e| CommandAck {
                id: e.id.clone(),
                outcome: e.outcome.clone(),
            })
            .collect()
    }

    /// Whether an update is under way: accepted and not ended.
    fn update_under_way(&self) -> bool {
        self.journal
            .iter()
            .any(|e| e.outcome == Outcome::Accepted && matches!(e.op, Operation::Update { .. }))
    }

    /// Fail interrupted updates and their progress, except the update on trial.
    /// Resolve accepted runner commands through `runner` using the relay's runners.
    /// Return whether anything changed.
    fn fail_interrupted(&mut self, runner: impl Fn(&str, &Operation) -> Outcome) -> bool {
        const WHY: &str = "interrupted by a restart";
        let on_trial = self.trial.as_ref().map(|t| t.command.clone());
        let mut changed = false;
        for e in &mut self.journal {
            if e.outcome == Outcome::Accepted && on_trial.as_ref() != Some(&e.id) {
                e.outcome = match e.op {
                    Operation::Update { .. } => Outcome::Failed {
                        message: WHY.to_string(),
                    },
                    _ => runner(&e.id, &e.op),
                };
                changed = true;
            }
        }
        if let Some(u) = &mut self.update
            && matches!(
                u.phase,
                UpdatePhase::Downloading | UpdatePhase::Draining | UpdatePhase::Validating
            )
            && on_trial.as_ref() != Some(&u.command)
        {
            u.phase = UpdatePhase::Failed;
            u.message = Some(WHY.to_string());
            changed = true;
        }
        changed
    }

    /// The hub stored `ack`.
    fn recorded(&mut self, ack: &CommandAck) {
        if let Some(e) = self.journal.iter_mut().find(|e| e.id == ack.id) {
            e.recorded = Some(ack.outcome.clone());
        }
    }
}

/// How runner command `id`, `op`, accepted before a restart, ended, from the runners the
/// relay has: an add done if a runner file names it, else failed as GitLab unreachable, to be
/// added again; a removal done if carried out, else failed.
fn interrupted(runners: &Runners, id: &str, op: &Operation) -> Outcome {
    let done = match op {
        Operation::AddRunner { .. } => runners.added_by(id),
        Operation::RemoveRunner {
            name,
            runner_id,
            command,
        } => runners.removed(name, *runner_id, command),
        Operation::Update { .. } => false,
    };
    match (done, op) {
        (true, _) => Outcome::Done,
        (false, Operation::AddRunner { .. }) => RunnerFailure::GitlabUnreachable.outcome(),
        (false, _) => RunnerFailure::Other.outcome(),
    }
}

/// The previous binary's part in a trial, run by `run` before anything else, under the
/// relay's lock ([`trial::on_start`]).
pub fn on_start(state_dir: &Path, now: u64) -> Start {
    trial::on_start::<Persisted>(&crate::relay::dir(state_dir), now)
}

/// The relay's side of the hub's commands: what it was sent and how each went, and the update
/// they start.
pub struct Updater {
    /// `<state_dir>/hub`.
    dir: PathBuf,
    relay: Arc<Relay>,
    hub: HubConfig,
    policy: vk_peer::release_key::Policy,
    status: Arc<Status>,
    /// Stops the runners' job requests before the release is executed.
    shutdown: Arc<ShutdownHandle>,
    /// The runners the hub adds and removes.
    runners: Arc<Runners>,
    persisted: Mutex<Persisted>,
    /// Why the persisted state could not be read: no update is taken, and the file is left
    /// as it is.
    broken: Option<String>,
    /// Whether an update stopped the job requests and is executing the release, or has given
    /// up: until then, the relay must not end with its runners' last job.
    handover: watch::Sender<Handover>,
}

/// Where an update is in taking over from the running relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handover {
    None,
    /// The job requests are stopped: the release is about to run.
    Started,
    /// The relay stopped instead: it ends as it was told.
    Ended,
}

impl std::fmt::Debug for Updater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updater")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl Updater {
    /// The updater of the relay `state_dir` holds, with what it last kept; an interrupted
    /// update is failed, and the binary `run` started from recorded as the installed one. A
    /// state that cannot be read or written is logged, and the relay takes no update: what the
    /// hub asked must never stop it.
    pub fn open(
        state_dir: &Path,
        relay: Arc<Relay>,
        hub: HubConfig,
        status: Arc<Status>,
        shutdown: Arc<ShutdownHandle>,
        runners: Arc<Runners>,
    ) -> Result<Arc<Self>> {
        let dir = crate::relay::dir(state_dir);
        let (persisted, broken) = match Self::load(&dir, &relay, &runners) {
            Ok(p) => (p, None),
            Err(e) => {
                log::error!(error = format!("{e:#}").as_str(); "The update state cannot be used; taking no update");
                (Persisted::default(), Some(format!("{e:#}")))
            }
        };
        let policy = hub.release_policy()?;
        Ok(Arc::new(Updater {
            dir,
            relay,
            hub,
            policy,
            status,
            shutdown,
            runners,
            persisted: Mutex::new(persisted),
            broken,
            handover: watch::channel(Handover::None).0,
        }))
    }

    /// The state in `dir`, made current for `relay`'s enrollment and this start, and saved if
    /// that changed it.
    fn load(dir: &Path, relay: &Relay, runners: &Runners) -> Result<Persisted> {
        let dir = &open_dir(dir)?;
        let mut persisted = Persisted::load(dir)?;
        let mut changed = persisted.adopt_issuer(&relay.enrollment.hub, &relay.enrollment.relay_id);
        changed |= persisted.fail_interrupted(|id, op| interrupted(runners, id, op));
        if let Ok(exe) = std::env::current_exe()
            && let Some(installed) =
                trial::installed_after::<Persisted>(persisted.installed.as_deref(), exe, dir)
        {
            persisted.installed = Some(installed);
            changed = true;
        }
        if changed {
            persisted.save(dir)?;
        }
        Ok(persisted)
    }

    /// Wait, once the runners' loop has ended, for an update that stopped its job requests to
    /// execute the release, which does not return, or to give up because the relay is
    /// stopping. Returns at once when no update stopped them.
    pub async fn handed_over(&self) {
        let mut rx = self.handover.subscribe();
        // The sender is `self`'s, so an error cannot come.
        let _ = rx.wait_for(|h| *h != Handover::Started).await;
    }

    /// Whether the relay is stopping, or was just told to.
    fn stopping(&self) -> bool {
        self.shutdown.stopping() || trial::signalled()
    }

    fn persisted(&self) -> std::sync::MutexGuard<'_, Persisted> {
        self.persisted.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change the persisted state with `f`, save it, and wake the session to report. Nothing
    /// changes in memory when the save fails; on disk, the new state may have been published.
    fn change<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R> {
        let out = {
            let mut p = self.persisted();
            let mut next = p.clone();
            let out = f(&mut next);
            next.save(&open_dir(&self.dir)?)?;
            *p = next;
            out
        };
        self.status.touch();
        Ok(out)
    }

    /// The update in progress, or the last one's end.
    pub fn progress(&self) -> Option<UpdateProgress> {
        self.persisted().update.clone()
    }

    /// The acks the hub has not stored yet.
    pub fn unrecorded(&self) -> Vec<CommandAck> {
        self.persisted().unrecorded()
    }

    /// The hub stored `ack`: it is not sent again. Nothing to keep with a state that cannot be
    /// read, which is left as it is.
    pub fn recorded(&self, ack: &CommandAck) -> Result<()> {
        let stored = self
            .persisted()
            .entry(&ack.id)
            .is_none_or(|e| e.recorded.as_ref() == Some(&ack.outcome));
        // Nothing to save: an ack sent twice is recorded twice.
        if self.broken.is_some() || stored {
            return Ok(());
        }
        self.change(|p| p.recorded(ack))
    }

    /// Take `command`: answer one journaled already with its outcome, refuse an expired one,
    /// one `[hub] allow` does not list, or an update this relay would not install, and start
    /// the others. The ack to send now.
    pub fn command(self: &Arc<Self>, command: Command) -> Result<CommandAck> {
        if let Some(entry) = self.persisted().entry(&command.id) {
            return Ok(CommandAck {
                id: entry.id.clone(),
                outcome: entry.outcome.clone(),
            });
        }
        if let Some(why) = &self.broken {
            // Not journaled: there is no journal to keep it in.
            return Ok(CommandAck {
                id: command.id,
                outcome: Outcome::Refused {
                    reason: format!("the relay's update state cannot be used: {why}"),
                },
            });
        }
        let now = vk_peer::now_secs();
        if !matches!(command.op, Operation::Update { .. }) {
            return self.runner_command(command, now);
        }
        let outcome = if command.expires_at <= now {
            Outcome::Expired
        } else if !self.hub.allows(command.op.allowed_by()) {
            Outcome::Refused {
                reason: format!(
                    "this relay's [hub] allow does not list {}",
                    command.op.allowed_by()
                ),
            }
        } else {
            match self.accept(&command) {
                Ok(outcome) => outcome,
                Err(reason) => Outcome::Refused { reason },
            }
        };
        let (id, op) = (command.id.clone(), command.op.clone());
        self.change(|p| {
            // Under way from its acceptance on, so a report sent before the download starts
            // names it.
            if outcome == Outcome::Accepted
                && let Operation::Update {
                    version, sha256, ..
                } = &op
            {
                p.update = Some(UpdateProgress {
                    command: id.clone(),
                    version: version.clone(),
                    sha256: sha256.clone(),
                    phase: UpdatePhase::Downloading,
                    message: None,
                });
            }
            p.journal(&id, op.clone(), command.expires_at, outcome.clone(), now);
        })?;
        if outcome == Outcome::Accepted {
            let updater = self.clone();
            tokio::spawn(async move {
                if let Err(e) = updater.prepare(&command).await {
                    log::error!(error = format!("{e:#}").as_str(); "Update failed");
                    if let Err(e) = updater.failed(&command, &format!("{e:#}")) {
                        log::error!(error = format!("{e:#}").as_str(); "Recording the failed update failed");
                    }
                }
            });
        }
        Ok(CommandAck { id, outcome })
    }

    /// Handle an unjournaled runner `command`: refuse it if expired or not allowed,
    /// remove the named runner, or accept an addition and run it in the background.
    /// Journal each command without its token and return the ack to send now.
    fn runner_command(self: &Arc<Self>, command: Command, now: u64) -> Result<CommandAck> {
        let outcome = if command.expires_at <= now {
            RunnerFailure::Expired.outcome()
        } else if !self.hub.allows(command.op.allowed_by()) {
            RunnerFailure::NotAllowed.outcome()
        } else {
            Outcome::Accepted
        };
        let id = command.id.clone();
        let kept = command.op.without_token();
        // Journaled before it is acted on: a restart ends it from the runners the relay has.
        self.change(|p| p.journal(&id, kept, command.expires_at, outcome.clone(), now))?;
        if outcome != Outcome::Accepted {
            return Ok(CommandAck { id, outcome });
        }
        match command.op {
            Operation::RemoveRunner {
                name,
                runner_id,
                command: added_by,
            } => {
                let outcome = match self.runners.remove(&name, runner_id, &added_by) {
                    Ok(()) => Outcome::Done,
                    Err(f) => f.outcome(),
                };
                self.change(|p| p.set_outcome(&id, outcome.clone()))?;
                Ok(CommandAck { id, outcome })
            }
            Operation::AddRunner {
                name,
                token,
                placement,
                limit,
                request_concurrency,
            } => {
                let updater = self.clone();
                let ack = CommandAck {
                    id: id.clone(),
                    outcome,
                };
                tokio::spawn(async move {
                    let outcome = match updater
                        .runners
                        .add(&id, &name, &token, &placement, limit, request_concurrency)
                        .await
                    {
                        Ok(_) => Outcome::Done,
                        Err(f) => {
                            log::warn!(runner = name.as_str(), failure = f.as_str(); "Adding the runner the hub asked for failed");
                            f.outcome()
                        }
                    };
                    updater.settle(&id, outcome).await;
                });
                Ok(ack)
            }
            Operation::Update { .. } => Err(anyhow!("not a runner command")),
        }
    }

    /// Record that command `id` ended with `outcome`, trying again until the journal takes
    /// it: until then the hub hears it accepted.
    async fn settle(&self, id: &str, outcome: Outcome) {
        let mut pause = Duration::from_secs(1);
        while let Err(e) = self.change(|p| p.set_outcome(id, outcome.clone())) {
            log::error!(error = format!("{e:#}").as_str(); "Recording how a runner command ended failed; trying again");
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(60));
        }
    }

    /// Whether the relay takes `command`, an update: `Ok` with its first outcome, `Err` with
    /// why it refuses.
    fn accept(&self, command: &Command) -> Result<Outcome, String> {
        let Operation::Update {
            version,
            sha256,
            size,
            signature,
        } = &command.op
        else {
            return Err("not an update".to_string());
        };
        if self.stopping() {
            return Err("the relay is stopping".to_string());
        }
        if self.persisted().update_under_way() {
            return Err("an update is under way already".to_string());
        }
        let installed = self.persisted().installed.clone();
        trial::check::<Persisted>(
            &Asked {
                version,
                sha256,
                size: *size,
                signature: signature.as_deref(),
            },
            env!("CARGO_PKG_VERSION"),
            self.hub.allow_downgrade,
            &self.policy,
            installed.as_deref(),
            &open_dir(&self.dir).map_err(|e| format!("{e:#}"))?,
        )
    }

    /// Record that the update `command` failed with `why`. A trial recorded before an exec that
    /// failed is undone, and its release dropped: no release runs on trial.
    fn failed(&self, command: &Command, why: &str) -> Result<()> {
        let Operation::Update {
            version, sha256, ..
        } = &command.op
        else {
            return Ok(());
        };
        trial::failed(self, &command.id, version, sha256, why)
    }

    /// Carry out the update `command` was accepted for: download and check the release, keep
    /// the running binary, end the job requests, record the trial and execute the release.
    /// Returns an error on a failure before the job requests are stopped. After that it does
    /// not return, unless the relay is stopping: then it records the failure itself, its trial
    /// undone, before letting the relay end, and returns `Ok`.
    async fn prepare(&self, command: &Command) -> Result<()> {
        let Operation::Update {
            version,
            sha256,
            size,
            ..
        } = &command.op
        else {
            return Err(anyhow!("not an update"));
        };
        let progress = |phase| UpdateProgress {
            command: command.id.clone(),
            version: version.clone(),
            sha256: sha256.clone(),
            phase,
            message: None,
        };
        let fetch = vk_peer::update::Download {
            hub: &self.relay.enrollment.hub,
            tls: &self.relay.tls,
            identity: &self.relay.identity,
            id: &self.relay.enrollment.relay_id,
            id_header: vk_hub_proto::client::RELAY_HEADER,
            path: vk_hub_proto::gitlab::RELEASE_PATH,
            sign: vk_hub_proto::download_message,
            sha256,
            size: *size,
            mode: 0o700,
        };
        let installed = self.persisted().installed.clone();
        let dir = open_dir(&self.dir)?;
        let (trial, binary) =
            trial::stage::<Persisted>(&dir, &fetch, &command.id, version, installed).await?;
        if self.stopping() {
            return Err(anyhow!("the relay is stopping"));
        }
        self.change(|p| p.update = Some(progress(UpdatePhase::Draining)))?;
        log::info!(version = version.as_str(); "Updating: no new job requests; waiting for those out to end");
        self.handover.send_replace(Handover::Started);
        self.shutdown.stop_requests();
        let e = self.hand_over(command, trial, &binary).await;
        if self.stopping() {
            // SIGTERM or SIGINT came meanwhile: the relay stops, as it was told, its trial
            // undone first so that no later start executes the release.
            if let Err(e) = self.failed(command, &format!("{e:#}")) {
                log::error!(error = format!("{e:#}").as_str(); "Recording the failed update failed");
            }
            self.handover.send_replace(Handover::Ended);
            return Ok(());
        }
        // Its runners no longer ask for jobs: this binary starts over, as a restart would.
        if let Err(e) = self.failed(command, &format!("{e:#}")) {
            log::error!(error = format!("{e:#}").as_str(); "Recording the failed update failed");
        }
        log::error!(error = format!("{e:#}").as_str(); "The update failed; starting this vk-gitlab again");
        let again = Binary::open(Path::new("/proc/self/exe"), None)
            .map_or_else(|e| e, |own| exec(&own, None));
        log::error!(error = format!("{again:#}").as_str(); "Starting again failed; exiting for the supervisor to restart the relay");
        std::process::exit(1);
    }

    /// Once the job requests have ended, record `trial` and execute `binary`, the release, in
    /// place of this one; returns only why it did not. A relay that starts stopping meanwhile
    /// does not execute the release, and its trial is undone.
    async fn hand_over(&self, command: &Command, trial: Trial, binary: &Binary) -> anyhow::Error {
        let Operation::Update { version, .. } = &command.op else {
            return anyhow!("not an update");
        };
        if tokio::time::timeout(REQUESTS_WAIT, self.shutdown.requests_ended())
            .await
            .is_err()
        {
            log::warn!(waited_s = REQUESTS_WAIT.as_secs(); "Job requests still out, or jobs not recorded; executing the release all the same");
        }
        if self.stopping() {
            return anyhow!("the relay is stopping");
        }
        let trial = Trial {
            deadline: vk_peer::now_secs() + TRIAL_WINDOW.as_secs(),
            ..trial
        };
        let deadline = trial.deadline;
        let progress = UpdateProgress {
            command: command.id.clone(),
            version: version.clone(),
            sha256: trial.sha256.clone(),
            phase: UpdatePhase::Validating,
            message: None,
        };
        if let Err(e) = self.change(|p| {
            p.trial = Some(trial);
            p.update = Some(progress);
        }) {
            return e;
        }
        // A signal is noted as it arrives, before the task handling it runs: one that comes
        // after this check, in the exec itself, is lost with this process, and the
        // supervisor's own timeout ends the release instead.
        if self.stopping() {
            return anyhow!("the relay is stopping");
        }
        log::warn!(version = version.as_str(); "Executing vk-gitlab on trial; running jobs resume from the state files");
        exec(binary, Some(deadline))
    }

    /// The release on trial reached the hub: record that it passed, install it over the
    /// installed binary and report the update done ([`trial::confirm`]).
    pub fn confirm(&self) {
        trial::confirm(self);
    }
}

impl Keeper for Updater {
    type Ledger = Persisted;

    fn dir(&self) -> std::io::Result<Dir> {
        Dir::open(&self.dir)
    }

    fn trial(&self) -> Option<Trial> {
        self.persisted().trial.clone()
    }

    fn change<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R> {
        Updater::change(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A distant deadline distinct from the passed marker.
    const LATER: u64 = 1 << 40;

    fn temp(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("vk-gitlab-update-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(crate::relay::dir(&root)).unwrap();
        root
    }

    fn update() -> Operation {
        Operation::Update {
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            size: 1,
            signature: None,
        }
    }

    fn trial_of(command: &str, dir: &Path, attempts: u32, deadline: u64) -> Trial {
        Trial {
            command: command.into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            exe: dir.join("absent-exe"),
            exe_id: (0, 0),
            next: dir.join("absent-next"),
            previous: "1".repeat(64),
            attempts,
            deadline,
            confirmed: false,
        }
    }

    #[test]
    fn an_ack_is_repeated_until_the_hub_stores_it() {
        let mut p = Persisted::default();
        p.journal("a", update(), 10, Outcome::Accepted, 0);
        assert_eq!(p.unrecorded().len(), 1);
        p.recorded(&CommandAck {
            id: "a".into(),
            outcome: Outcome::Accepted,
        });
        assert!(p.unrecorded().is_empty());
        p.set_outcome("a", Outcome::Done);
        assert_eq!(p.unrecorded()[0].outcome, Outcome::Done);
    }

    #[test]
    fn another_hub_s_commands_are_forgotten_but_the_installed_binary() {
        let mut p = Persisted::default();
        p.adopt_issuer("https://a", "1");
        p.journal("x", update(), 10, Outcome::Done, 0);
        p.installed = Some(PathBuf::from("/usr/local/bin/vk-gitlab"));
        p.adopt_issuer("https://a", "1");
        assert!(p.entry("x").is_some());
        p.adopt_issuer("https://b", "1");
        assert!(p.entry("x").is_none());
        assert!(p.installed.is_some());
    }

    #[test]
    fn the_journal_is_bounded_by_settled_entries() {
        let mut p = Persisted::default();
        for i in 0..JOURNAL_MAX + 10 {
            let id = i.to_string();
            p.journal(&id, update(), 10, Outcome::Done, 0);
            p.recorded(&CommandAck {
                id,
                outcome: Outcome::Done,
            });
        }
        assert_eq!(p.journal.len(), JOURNAL_MAX);
        assert!(p.entry("0").is_none());
    }

    /// Entries the hub never stored go too once expired, but not before, nor an update under
    /// way.
    #[test]
    fn the_journal_drops_expired_entries_the_hub_never_stored() {
        let mut p = Persisted::default();
        p.journal("accepted", update(), 10, Outcome::Accepted, 0);
        p.journal("live", update(), 1000, Outcome::Done, 0);
        for i in 0..JOURNAL_MAX {
            p.journal(&i.to_string(), update(), 10, Outcome::Done, 100);
        }
        assert_eq!(p.journal.len(), JOURNAL_MAX);
        assert!(p.entry("accepted").is_some() && p.entry("live").is_some());
        assert!(p.entry("0").is_none() && p.entry("1").is_none());
    }

    #[test]
    fn a_restart_fails_the_update_it_interrupted_but_the_trial() {
        let progress = |command: &str, phase| UpdateProgress {
            command: command.into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            phase,
            message: None,
        };
        let mut p = Persisted::default();
        p.journal("u", update(), 10, Outcome::Accepted, 0);
        p.update = Some(progress("u", UpdatePhase::Draining));
        assert!(p.update_under_way());
        assert!(p.fail_interrupted(|_, _| Outcome::Done));
        assert!(matches!(
            p.entry("u").unwrap().outcome,
            Outcome::Failed { .. }
        ));
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::Failed);
        assert!(!p.update_under_way());
        assert!(!p.fail_interrupted(|_, _| Outcome::Done));

        // The update on trial goes on: the release confirms or the previous binary ends it.
        p.journal("t", update(), 10, Outcome::Accepted, 0);
        p.update = Some(progress("t", UpdatePhase::Validating));
        p.trial = Some(trial_of("t", Path::new("/"), 1, 1));
        assert!(!p.fail_interrupted(|_, _| Outcome::Done));
        assert_eq!(p.entry("t").unwrap().outcome, Outcome::Accepted);
        assert!(p.update_under_way());
    }

    /// A restart ends an accepted runner command from the runners the relay has: an add done
    /// when a runner names its command, failed to be added again when none does; a removal
    /// done once carried out. Neither is an update under way.
    #[test]
    fn a_restart_ends_runner_commands_from_the_relay_s_runners() {
        let placement = vk_hub_proto::gitlab::RunnerPlacement {
            envelope: crate::dispatch::Envelope {
                mem_mib: 1024,
                cpus: 1,
                disk_bytes: 1 << 30,
            },
        };
        let origin = |command: &str, removed| crate::config::HubOrigin {
            command: command.repeat(32),
            runner_id: 7,
            removed,
        };
        let mut cfg = crate::config::Config::parse(
            "[gitlab]\nurl = \"https://g\"\n[hub]\nallow = [\"runners\"]\n",
            Path::new("/"),
        )
        .unwrap();
        for (name, o) in [("kept", origin("a", false)), ("gone", origin("b", true))] {
            let r = crate::config::RunnerConfig::from_hub(name, "glrt-x", &placement, None, 1, o)
                .unwrap();
            cfg.runners.push(r);
        }
        let status = Status::new(&cfg, "s_test", "host");
        let (runners, _changes) = Runners::new(&cfg, "s_test", status);
        let add = |name: &str| Operation::AddRunner {
            name: name.into(),
            token: Default::default(),
            placement: placement.clone(),
            limit: None,
            request_concurrency: 1,
        };
        let remove = |name: &str, command: &str| Operation::RemoveRunner {
            name: name.into(),
            runner_id: 7,
            command: command.repeat(32),
        };
        let mut p = Persisted::default();
        for (id, op) in [
            ("a", add("kept")),
            ("c", add("lost")),
            ("d", remove("gone", "b")),
            ("e", remove("kept", "a")),
        ] {
            p.journal(&id.repeat(32), op, 10, Outcome::Accepted, 0);
        }
        assert!(!p.update_under_way());
        assert!(p.fail_interrupted(|id, op| interrupted(&runners, id, op)));
        let outcome = |id: &str| p.entry(&id.repeat(32)).unwrap().outcome.clone();
        assert_eq!(outcome("a"), Outcome::Done);
        assert_eq!(outcome("c"), RunnerFailure::GitlabUnreachable.outcome());
        assert_eq!(outcome("d"), Outcome::Done);
        assert_eq!(outcome("e"), RunnerFailure::Other.outcome());
    }

    #[test]
    fn a_state_that_cannot_be_read_does_not_stop_the_relay() {
        let root = temp("corrupt");
        let dir = crate::relay::dir(&root);
        std::fs::write(dir.join(STATE_FILE), b"{ not json").unwrap();
        assert!(matches!(on_start(&root, 1), Start::Run));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The relay's own state file holds its trial: one past its attempts is rolled back there,
    /// its command failed in the journal.
    #[test]
    fn a_trial_past_its_attempts_is_rolled_back_in_the_relay_s_state() {
        let root = temp("attempts");
        let dir = crate::relay::dir(&root);
        let mut p = Persisted::default();
        p.journal("c", update(), u64::MAX, Outcome::Accepted, 0);
        p.trial = Some(trial_of("c", &dir, trial::MAX_ATTEMPTS, LATER));
        p.save(&open_dir(&dir).unwrap()).unwrap();
        assert!(matches!(on_start(&root, 1), Start::Run));
        let p = Persisted::load(&open_dir(&dir).unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::RolledBack);
        assert!(matches!(
            p.entry("c").unwrap().outcome,
            Outcome::Failed { .. }
        ));
        assert!(!p.update_under_way());
        let _ = std::fs::remove_dir_all(&root);
    }
}
